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

package identity

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/uuid"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

var (
	ErrBindingConflict    = errors.New("BindingConflict")
	ErrBindingUnavailable = errors.New("BindingUnavailable")
	ErrOwnerMismatch      = errors.New("OwnerMismatch")
	ErrBindingMissing     = errors.New("BindingMissing")
)

// BindingTarget pins a reconcile to the observed owners and authorized
// registration. Key and InfrastructureUID identify the concrete ZStackMachine.
type BindingTarget struct {
	Key                                       client.ObjectKey
	InfrastructureUID, MachineUID, ClusterUID types.UID
	Scope                                     contracts.Scope
}

// BindingStore requires a direct API reader (manager.GetAPIReader), not an
// informer cache. Only the controller account may write the reserved annotation.
type BindingStore struct {
	Reader    client.Reader
	Writer    client.Writer
	Authorize Authorize
}

// A single versioned annotation commits the instance identity and the original
// create correlation ID together. Keep this wire format independent of SDKs.
type bindingRecord struct {
	Version                  int                `json:"version"`
	Platform                 contracts.Platform `json:"platform"`
	Namespace                string             `json:"namespace"`
	ConnectionID             string             `json:"connectionID"`
	Project                  string             `json:"project"`
	ClusterUID               types.UID          `json:"clusterUID"`
	MachineUID               types.UID          `json:"machineUID"`
	InfrastructureUID        types.UID          `json:"infrastructureUID"`
	InfrastructureClusterUID types.UID          `json:"infrastructureClusterUID"`
	VMUUID                   string             `json:"vmUUID"`
	CreateID                 string             `json:"createID"`
}

func (r bindingRecord) operation() contracts.Operation {
	return contracts.Operation{
		Action: contracts.Create, ID: r.CreateID,
		Binding: contracts.Binding{
			Scope:      contracts.Scope{Platform: r.Platform, Namespace: r.Namespace, ConnectionID: r.ConnectionID, Project: r.Project},
			ClusterUID: string(r.ClusterUID), MachineUID: string(r.MachineUID), VMUUID: r.VMUUID,
		},
	}
}

func newID() string { return strings.ReplaceAll(string(uuid.NewUUID()), "-", "") }

var compactUUID = regexp.MustCompile("^[0-9a-f]{32}$")

// Ensure persists once with a resourceVersion precondition. On conflict or
// uncertain acknowledgement the caller must requeue, never submit a candidate.
func (s BindingStore) Ensure(ctx context.Context, t BindingTarget) (contracts.Operation, error) {
	vm, record, err := s.load(ctx, t, false)
	if err == nil {
		return record.operation(), nil
	}
	if !errors.Is(err, ErrBindingMissing) {
		return contracts.Operation{}, err
	}
	if s.Writer == nil || ctx.Err() != nil {
		return contracts.Operation{}, ErrBindingUnavailable
	}
	record.VMUUID, record.CreateID = newID(), newID()
	data, err := json.Marshal(record)
	if err != nil {
		return contracts.Operation{}, ErrBindingUnavailable
	}
	patch := client.MergeFromWithOptions(vm.DeepCopy(), client.MergeFromWithOptimisticLock{})
	if vm.Annotations == nil {
		vm.Annotations = map[string]string{}
	}
	vm.Annotations[infrav1.InstanceBindingAnnotation] = string(data)
	if err = s.Writer.Patch(ctx, vm, patch); err != nil {
		if apierrors.IsConflict(err) {
			return contracts.Operation{}, ErrBindingConflict
		}
		return contracts.Operation{}, ErrBindingUnavailable
	}
	_, saved, err := s.load(ctx, t, false)
	if err != nil {
		return contracts.Operation{}, err
	}
	if saved != record {
		return contracts.Operation{}, ErrBindingImmutable
	}
	return saved.operation(), nil
}

// Read verifies a persisted intent without allocating identities. Deleting
// objects are readable for recovery and retirement, never for new creates.
func (s BindingStore) Read(ctx context.Context, t BindingTarget) (contracts.Operation, error) {
	_, record, err := s.load(ctx, t, true)
	if err != nil {
		return contracts.Operation{}, err
	}
	return record.operation(), nil
}

// WithCreateBinding rechecks the exact persisted intent immediately before
// dispatch. The VM service still owns submission deduplication, platform
// ownership checks and recovery of ambiguous outcomes.
func (s BindingStore) WithCreateBinding(ctx context.Context, t BindingTarget, op contracts.Operation, dispatch func(context.Context, contracts.Operation) error) error {
	vm, record, err := s.load(ctx, t, false)
	if err != nil {
		return err
	}
	if op != record.operation() {
		return ErrBindingImmutable
	}
	// Detect a concurrent update, replacement or deletion during authorization.
	var current infrav1.ZStackMachine
	if err = s.Reader.Get(ctx, t.Key, &current); err != nil || ctx.Err() != nil || dispatch == nil {
		return ErrBindingUnavailable
	}
	if current.UID != t.InfrastructureUID || current.ResourceVersion != vm.ResourceVersion || current.DeletionTimestamp != nil {
		return ErrBindingConflict
	}
	// Authorization may have blocked while an owner was replaced or paused.
	infra, err := s.owners(ctx, t, &current, false)
	if err != nil {
		return err
	}
	if infra.UID != record.InfrastructureClusterUID || contracts.Platform(infra.Spec.Platform) != record.Platform || infra.Spec.Project != record.Project {
		return ErrOwnerMismatch
	}
	if ctx.Err() != nil {
		return ErrBindingUnavailable
	}
	return dispatch(ctx, op)
}

func (s BindingStore) load(ctx context.Context, t BindingTarget, readOnly bool) (*infrav1.ZStackMachine, bindingRecord, error) {
	var empty bindingRecord
	if s.Reader == nil || s.Authorize == nil || ctx.Err() != nil {
		return nil, empty, ErrBindingUnavailable
	}
	if t.Key.Namespace != t.Scope.Namespace || blank(t.Key.Namespace, t.Key.Name, string(t.InfrastructureUID), string(t.MachineUID), string(t.ClusterUID), t.Scope.Project, t.Scope.ConnectionID) {
		return nil, empty, ErrOwnerMismatch
	}
	vm := &infrav1.ZStackMachine{}
	if err := s.Reader.Get(ctx, t.Key, vm); err != nil {
		return nil, empty, ErrBindingUnavailable
	}
	if vm.UID != t.InfrastructureUID || client.ObjectKeyFromObject(vm) != t.Key || vm.ResourceVersion == "" {
		return nil, empty, ErrOwnerMismatch
	}
	infra, err := s.owners(ctx, t, vm, readOnly)
	if err != nil {
		return nil, empty, err
	}
	reg, err := s.Authorize.resolve(ctx, Request{
		Namespace: t.Key.Namespace, Platform: contracts.Platform(infra.Spec.Platform), Project: infra.Spec.Project, NetworkID: infra.Spec.NetworkID,
		ConnectionSecret: client.ObjectKey{Namespace: t.Key.Namespace, Name: infra.Spec.ConnectionSecret},
	})
	if err != nil {
		return nil, empty, err
	}
	if ctx.Err() != nil {
		return nil, empty, ErrBindingUnavailable
	}
	if reg.Scope != t.Scope {
		return nil, empty, ErrBindingImmutable
	}
	expected := bindingRecord{
		Version: 1, Namespace: t.Scope.Namespace, Platform: t.Scope.Platform, ConnectionID: t.Scope.ConnectionID, Project: t.Scope.Project,
		ClusterUID: t.ClusterUID, MachineUID: t.MachineUID, InfrastructureUID: vm.UID, InfrastructureClusterUID: infra.UID,
	}
	raw, found := vm.Annotations[infrav1.InstanceBindingAnnotation]
	if !found {
		if vm.Spec.ProviderID != "" || vm.Status.VMUUID != "" || vm.Status.Operation != nil || (vm.Status.Initialization.Provisioned != nil && *vm.Status.Initialization.Provisioned) {
			return nil, empty, ErrBindingImmutable
		}
		return vm, expected, ErrBindingMissing
	}
	var saved bindingRecord
	if json.Unmarshal([]byte(raw), &saved) != nil || !compactUUID.MatchString(saved.VMUUID) || !compactUUID.MatchString(saved.CreateID) {
		return nil, empty, ErrBindingImmutable
	}
	// Compare canonical bytes to reject duplicate fields and unknown formats.
	expected.VMUUID, expected.CreateID = saved.VMUUID, saved.CreateID
	canonical, err := json.Marshal(expected)
	if err != nil || string(canonical) != raw {
		return nil, empty, ErrBindingImmutable
	}
	// An observation cannot grant ownership, but disagreement requires
	// investigation before either creation or retirement proceeds.
	if vm.Status.VMUUID != "" && vm.Status.VMUUID != saved.VMUUID {
		return nil, empty, ErrOwnerMismatch
	}
	if id := vm.Spec.ProviderID; id != "" && id != ProviderID(saved.operation().Binding) {
		return nil, empty, ErrOwnerMismatch
	}
	return vm, saved, nil
}

// CheckRetiringWorker is a fenced read. Unlike WithCreateBinding it
// exposes no dispatch function and can never allocate or change a binding.
func (s BindingStore) CheckRetiringWorker(ctx context.Context, t BindingTarget, op contracts.Operation) error {
	vm, record, err := s.load(ctx, t, true)
	if err != nil {
		return err
	}
	if record.operation() != op {
		return ErrBindingImmutable
	}
	var current infrav1.ZStackMachine
	if s.Reader.Get(ctx, t.Key, &current) != nil || current.UID != t.InfrastructureUID || current.ResourceVersion != vm.ResourceVersion || current.DeletionTimestamp != nil {
		return ErrBindingConflict
	}
	infra, err := s.checkOwners(ctx, t, &current, false, true)
	if err != nil || infra.UID != record.InfrastructureClusterUID || contracts.Platform(infra.Spec.Platform) != record.Platform || infra.Spec.Project != record.Project || ctx.Err() != nil {
		return ErrOwnerMismatch
	}
	return nil
}

func (s BindingStore) owners(ctx context.Context, t BindingTarget, vm *infrav1.ZStackMachine, readOnly bool) (*infrav1.ZStackCluster, error) {
	return s.checkOwners(ctx, t, vm, readOnly, false)
}

func (s BindingStore) checkOwners(ctx context.Context, t BindingTarget, vm *infrav1.ZStackMachine, readOnly, retiring bool) (*infrav1.ZStackCluster, error) {
	owner := metav1.GetControllerOf(vm)
	if owner == nil || owner.APIVersion != clusterv1.GroupVersion.String() || owner.Kind != "Machine" || owner.UID != t.MachineUID || owner.Name == "" {
		return nil, ErrOwnerMismatch
	}
	var machine clusterv1.Machine
	key := client.ObjectKey{Namespace: t.Key.Namespace, Name: owner.Name}
	if err := s.Reader.Get(ctx, key, &machine); err != nil {
		return nil, ErrBindingUnavailable
	}
	ref := machine.Spec.InfrastructureRef
	if machine.UID != t.MachineUID || client.ObjectKeyFromObject(&machine) != key || machine.Spec.ClusterName == "" ||
		ref.Kind != "ZStackMachine" || ref.APIGroup != infrav1.GroupVersion.Group || ref.Name != vm.Name {
		return nil, ErrOwnerMismatch
	}
	var cluster clusterv1.Cluster
	key.Name = machine.Spec.ClusterName
	if err := s.Reader.Get(ctx, key, &cluster); err != nil {
		return nil, ErrBindingUnavailable
	}
	ref = cluster.Spec.InfrastructureRef
	if cluster.UID != t.ClusterUID || client.ObjectKeyFromObject(&cluster) != key || ref.Kind != "ZStackCluster" || ref.APIGroup != infrav1.GroupVersion.Group || ref.Name == "" {
		return nil, ErrOwnerMismatch
	}
	var infra infrav1.ZStackCluster
	key.Name = ref.Name
	if err := s.Reader.Get(ctx, key, &infra); err != nil {
		return nil, ErrBindingUnavailable
	}
	if infra.UID == "" || client.ObjectKeyFromObject(&infra) != key || infra.Spec.NetworkID != vm.Spec.NetworkID || !ownedByCluster(&infra, &cluster) {
		return nil, ErrOwnerMismatch
	}
	if !readOnly && !activeOwners(&cluster, &machine, &infra, vm, retiring) {
		return nil, ErrBindingUnavailable
	}
	return &infra, nil
}

func activeOwners(cluster *clusterv1.Cluster, machine *clusterv1.Machine, infra *infrav1.ZStackCluster, vm *infrav1.ZStackMachine, retiring bool) bool {
	if retiring && !RetiringWorker(machine) {
		return false
	}
	if cluster.Spec.Paused != nil && *cluster.Spec.Paused {
		return false
	}
	for _, obj := range []client.Object{vm, machine, cluster, infra} {
		_, paused := obj.GetAnnotations()[clusterv1.PausedAnnotation]
		_, external := obj.GetAnnotations()[clusterv1.ManagedByAnnotation]
		if paused || external || obj.GetDeletionTimestamp() != nil && (!retiring || obj != machine) {
			return false
		}
	}
	return true
}

// Standalone CAPI clusters use a non-controller owner reference. Topology
// managed clusters set controller=true. Both must identify one exact owner.
func ownedByCluster(infra *infrav1.ZStackCluster, cluster *clusterv1.Cluster) bool {
	found := false
	for _, ref := range infra.OwnerReferences {
		if ref.Kind != "Cluster" || ref.APIVersion != clusterv1.GroupVersion.String() {
			if ref.Controller != nil && *ref.Controller {
				return false
			}
			continue
		}
		if found || ref.UID != cluster.UID || ref.Name != cluster.Name {
			return false
		}
		found = true
	}
	return found
}
