/*
Copyright 2026 The cluster-api-provider-zstack Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package vm coordinates per-machine provisioning inputs.
package vm

import (
	"bytes"
	"context"
	"errors"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

// Lookup and issuer errors are intentionally not wrapped. They can contain
// credentials, user data or information about objects in another namespace.
var (
	ErrBootstrapUnavailable = errors.New("BootstrapUnavailable")
	ErrBootstrapOwner       = errors.New("BootstrapOwnerMismatch")
	ErrBootstrapEmpty       = errors.New("BootstrapEmpty")
	ErrBootstrapTooLarge    = errors.New("BootstrapTooLarge")
	ErrBootstrapChannel     = errors.New("BootstrapChannelUnverified")
	ErrBootstrapChanged     = errors.New("BootstrapChanged")
	ErrBootstrapExpired     = errors.New("BootstrapExpired")
	ErrBootstrapEvidence    = errors.New("BootstrapEvidenceMismatch")
)

// The external CABPK v1beta2 reference is resolved independently of the
// manager's scheme, as in CAPI's external resource reconciliation.
var kubeadmConfigGVK = schema.GroupVersionKind{Group: "bootstrap.cluster.x-k8s.io", Version: "v1beta2", Kind: "KubeadmConfig"}

type BootstrapValidity uint8

const (
	// ExpiryUnknown requires verification by the guest. Never infer a deadline
	// from the object creation time, annotations or tokens inside user data.
	ExpiryUnknown BootstrapValidity = iota
	BeforeDeadline
)

// BootstrapVersion identifies a particular issuance without exposing the data.
type BootstrapVersion struct {
	MachineUID      types.UID
	Secret          client.ObjectKey
	SecretUID       types.UID
	ResourceVersion string
}

type BootstrapDeadline struct {
	Version   BootstrapVersion
	ExpiresAt time.Time
}

type BootstrapSource struct {
	// Use manager.GetAPIReader with the CAPI core v1beta2 scheme registered.
	Reader client.Reader
	// Issuer is a trusted, authenticated evidence source. A nil source or
	// (nil,nil) means no trustworthy deadline is available.
	Issuer func(context.Context, BootstrapVersion) (*BootstrapDeadline, error)
	Now    func() time.Time
}

// CheckReference checks the authorized machine's CABPK chain before opening
// a cloud session. This never grants delivery permission. WithBootstrap must
// repeat the read with live channel capabilities at submission.
func (s BootstrapSource) CheckReference(ctx context.Context, op c.Operation, key client.ObjectKey) error {
	if s.Reader == nil || op.Check(op.Binding.Scope, c.Create) != c.NoFailure || key.Namespace != op.Binding.Scope.Namespace || !validName(key.Name) {
		return ErrBootstrapOwner
	}
	_, data, err := s.read(ctx, op.Binding, key, corev1.MaxSecretSize)
	clear(data)
	return err
}

// WithBootstrap lends the adapter a copy of this Machine's raw value bytes.
// Supply an operation from the protected binding and fresh channel capabilities.
// The callback is synchronous and must not retain the material or log it.
func (s BootstrapSource) WithBootstrap(ctx context.Context, op c.Operation, key client.ObjectKey, caps c.Capabilities, deliver func(c.Bootstrap, BootstrapValidity)) error {
	if deliver == nil {
		return ErrBootstrapUnavailable
	}
	return s.withVersion(ctx, op, key, caps, func(data c.Bootstrap, validity BootstrapValidity, _ BootstrapVersion) {
		deliver(data, validity)
	})
}

func (s BootstrapSource) withVersion(ctx context.Context, op c.Operation, key client.ObjectKey, caps c.Capabilities, deliver func(c.Bootstrap, BootstrapValidity, BootstrapVersion)) error {
	if s.Reader == nil || ctx.Err() != nil {
		return ErrBootstrapUnavailable
	}
	if op.Check(caps.Scope, c.Create) != c.NoFailure || key.Namespace != caps.Scope.Namespace || !validName(key.Name) {
		return ErrBootstrapOwner
	}
	if caps.Permissions[c.BootstrapDeliver] != c.Allowed || caps.BootstrapDelivery != c.Allowed || caps.MaxBootstrapBytes < 1 {
		return ErrBootstrapChannel
	}
	version, data, err := s.read(ctx, op.Binding, key, caps.MaxBootstrapBytes)
	if err != nil {
		return err
	}
	defer clear(data)
	var evidence *BootstrapDeadline
	if s.Issuer != nil {
		evidence, err = s.Issuer(ctx, version)
		if err != nil {
			return ErrBootstrapUnavailable
		}
		if evidence != nil && (evidence.Version != version || evidence.ExpiresAt.IsZero()) {
			return ErrBootstrapEvidence
		}
		// The issuer may have blocked across credential rotation, ownership
		// changes, or deletion. Never lend a stale copy to the adapter.
		current, latest, readErr := s.read(ctx, op.Binding, key, caps.MaxBootstrapBytes)
		if readErr != nil {
			return readErr
		}
		defer clear(latest)
		if current != version || !bytes.Equal(data, latest) {
			return ErrBootstrapChanged
		}
	}
	if ctx.Err() != nil {
		return ErrBootstrapUnavailable
	}
	validity := ExpiryUnknown
	if evidence != nil {
		now := s.Now
		if now == nil {
			now = time.Now
		}
		if !now().Before(evidence.ExpiresAt) {
			return ErrBootstrapExpired
		}
		validity = BeforeDeadline
	}
	deliver(c.NewBootstrap(data), validity, version)
	return nil
}

func validName(name string) bool { return len(validation.IsDNS1123Subdomain(name)) == 0 }

func (s BootstrapSource) get(ctx context.Context, key client.ObjectKey, obj client.Object) error {
	if ctx.Err() != nil || s.Reader.Get(ctx, key, obj) != nil {
		return ErrBootstrapUnavailable
	}
	if client.ObjectKeyFromObject(obj) != key || obj.GetUID() == "" {
		return ErrBootstrapOwner
	}
	if obj.GetDeletionTimestamp() != nil {
		return ErrBootstrapUnavailable
	}
	return nil
}

// CABPK publishes a Secret owned by KubeadmConfig. CAPI sets the Machine as
// the config's controller. Names, labels or a Secret reference alone cannot
// substitute for either UID check.
func (s BootstrapSource) read(ctx context.Context, b c.Binding, key client.ObjectKey, limit int) (BootstrapVersion, []byte, error) {
	var zero BootstrapVersion
	var machine clusterv1.Machine
	if err := s.get(ctx, key, &machine); err != nil {
		return zero, nil, err
	}
	if string(machine.UID) != b.MachineUID || !validName(machine.Spec.ClusterName) {
		return zero, nil, ErrBootstrapOwner
	}
	ref := machine.Spec.Bootstrap.ConfigRef
	name := machine.Spec.Bootstrap.DataSecretName
	if name == nil || *name == "" {
		return zero, nil, ErrBootstrapUnavailable
	}
	if ref.APIGroup != kubeadmConfigGVK.Group || ref.Kind != kubeadmConfigGVK.Kind || !validName(ref.Name) || *name != ref.Name {
		return zero, nil, ErrBootstrapOwner
	}

	var cluster clusterv1.Cluster
	key.Name = machine.Spec.ClusterName
	if err := s.get(ctx, key, &cluster); err != nil {
		return zero, nil, err
	}
	if string(cluster.UID) != b.ClusterUID {
		return zero, nil, ErrBootstrapOwner
	}

	key.Name = ref.Name
	config, err := s.config(ctx, key, &machine)
	if err != nil {
		return zero, nil, err
	}

	var secret corev1.Secret
	key.Name = *name
	if err := s.get(ctx, key, &secret); err != nil {
		return zero, nil, err
	}
	if !controlledBy(&secret, config, kubeadmConfigGVK.GroupVersion().String(), kubeadmConfigGVK.Kind) ||
		secret.Type != clusterv1.ClusterSecretType || secret.Labels[clusterv1.ClusterNameLabel] != cluster.Name ||
		secret.ResourceVersion == "" {
		return zero, nil, ErrBootstrapOwner
	}
	raw := secret.Data["value"]
	if len(raw) == 0 {
		return zero, nil, ErrBootstrapEmpty
	}
	if len(raw) > limit {
		return zero, nil, ErrBootstrapTooLarge
	}
	return BootstrapVersion{MachineUID: machine.UID, Secret: key, SecretUID: secret.UID, ResourceVersion: secret.ResourceVersion}, bytes.Clone(raw), nil
}

func (s BootstrapSource) config(ctx context.Context, key client.ObjectKey, machine *clusterv1.Machine) (*unstructured.Unstructured, error) {
	obj := &unstructured.Unstructured{}
	obj.SetGroupVersionKind(kubeadmConfigGVK)
	if err := s.get(ctx, key, obj); err != nil {
		return nil, err
	}
	if obj.GroupVersionKind() != kubeadmConfigGVK || !controlledBy(obj, machine, clusterv1.GroupVersion.String(), "Machine") ||
		obj.GetLabels()[clusterv1.ClusterNameLabel] != machine.Spec.ClusterName {
		return nil, ErrBootstrapOwner
	}
	name, ok, err := unstructured.NestedString(obj.Object, "status", "dataSecretName")
	if err != nil || !ok || name != key.Name {
		return nil, ErrBootstrapOwner
	}
	ready, ok, err := unstructured.NestedBool(obj.Object, "status", "initialization", "dataSecretCreated")
	if err != nil || !ok || !ready {
		return nil, ErrBootstrapUnavailable
	}
	return obj, nil
}

func controlledBy(obj, owner client.Object, version, kind string) bool {
	ref := metav1.GetControllerOf(obj)
	return ref != nil && ref.APIVersion == version && ref.Kind == kind && ref.Name == owner.GetName() && ref.UID == owner.GetUID()
}
