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

// Package webhook protects provider-owned state on the infrastructure API.
// Schema, sizing and immutable platform/project checks live in the CRDs.
// No defaults are inferred from the environment or from credentials.
package webhook

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"

	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/webhook"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
)

// +kubebuilder:webhook:path=/validate-zstack,mutating=false,failurePolicy=fail,sideEffects=None,groups=infrastructure.cluster.x-k8s.io,resources=zstackclusters;zstackmachines;zstackmachinetemplates;zstackclusters/status;zstackmachines/status,verbs=create;update,versions=v1alpha1,name=validate.zstack.infrastructure.cluster.x-k8s.io,admissionReviewVersions=v1,timeoutSeconds=5

// Register derives the only trusted writer from the manager Pod's downward API.
func Register(server webhook.Server, namespace, account string) error {
	if len(validation.IsDNS1123Label(namespace)) != 0 || len(validation.IsDNS1123Subdomain(account)) != 0 {
		return errors.New("manager namespace and service account are required for admission")
	}
	writer := "system:serviceaccount:" + namespace + ":" + account
	server.Register("/validate-zstack", &admission.Webhook{Handler: guard{writer: writer}})
	return nil
}

type guard struct{ writer string }

// Project only the fields required for authorization. In particular, neither
// status nor any credential contents are used to establish the caller's identity.
type projection struct {
	Metadata metav1.ObjectMeta `json:"metadata"`
	Spec     struct {
		ProviderID       string                 `json:"providerID"`
		ConnectionSecret string                 `json:"connectionSecret"`
		Endpoint         *clusterv1.APIEndpoint `json:"controlPlaneEndpoint"`
	} `json:"spec"`
}

func (g guard) Handle(_ context.Context, req admission.Request) admission.Response {
	writer := g.writer != "" && req.UserInfo.Username == g.writer
	if req.SubResource == "status" {
		if !writer {
			return admission.Denied("status is controller-owned")
		}
		return admission.Allowed("")
	}
	var old, next projection
	if json.Unmarshal(req.Object.Raw, &next) != nil ||
		(req.Operation == admissionv1.Update && json.Unmarshal(req.OldObject.Raw, &old) != nil) {
		return admission.Denied("cannot verify infrastructure identity")
	}
	machine := req.Resource.Resource == "zstackmachines"
	clusterResource := req.Resource.Resource == "zstackclusters"
	if !validBinding(old.Metadata.Annotations, next.Metadata.Annotations, writer && machine, infrav1.InstanceBindingAnnotation) {
		return admission.Denied("instance binding is controller-owned and immutable")
	}
	if !validBinding(old.Metadata.Annotations, next.Metadata.Annotations, writer && clusterResource, infrav1.ClusterBindingAnnotation) {
		return admission.Denied("cluster binding is controller-owned and immutable")
	}
	if !validBinding(old.Metadata.Annotations, next.Metadata.Annotations, writer && machine, infrav1.NodeUIDAnnotation) {
		return admission.Denied("node UID is controller-owned and immutable")
	}
	if !validRetireClaim(old.Metadata, next.Metadata, writer && machine) {
		return admission.Denied("retirement claim is controller-owned and immutable")
	}
	if !validMachineFence(old.Metadata, next.Metadata, writer && machine) {
		return admission.Denied("machine finalizer and create journal are controller-owned")
	}
	if unsafeMetadata(next.Metadata) || !validApply(next.Metadata.Annotations, req.Resource.Resource) {
		return admission.Denied("sensitive metadata is prohibited")
	}
	if machine && old.Spec.ProviderID != next.Spec.ProviderID && (!writer || old.Spec.ProviderID != "") {
		return admission.Denied("spec.providerID is controller-owned and immutable once set")
	}
	if clusterResource {
		if !writer && slices.Contains(old.Metadata.Finalizers, infrav1.ClusterFinalizer) != slices.Contains(next.Metadata.Finalizers, infrav1.ClusterFinalizer) {
			return admission.Denied("cluster finalizer is controller-owned")
		}
		// Credentials can rotate in place. A different reference could silently
		// change the connection even when project and platform strings match.
		if req.Operation == admissionv1.Update && old.Spec.ConnectionSecret != next.Spec.ConnectionSecret {
			return admission.Denied("spec.connectionSecret is immutable")
		}
		if !writer && !sameEndpoint(old.Spec.Endpoint, next.Spec.Endpoint) {
			return admission.Denied("spec.controlPlaneEndpoint is controller-owned")
		}
	}
	return admission.Allowed("")
}

func validRetireClaim(before, after metav1.ObjectMeta, writer bool) bool {
	canClaim := writer && before.DeletionTimestamp != nil && slices.Contains(before.Finalizers, infrav1.MachineFinalizer) &&
		slices.Contains(after.Finalizers, infrav1.MachineFinalizer) && before.Annotations[infrav1.CreateJournalAnnotation] != ""
	return validBinding(before.Annotations, after.Annotations, canClaim, infrav1.RetireClaimAnnotation)
}

func validMachineFence(before, after metav1.ObjectMeta, writer bool) bool {
	old, had := before.Annotations[infrav1.CreateJournalAnnotation]
	next, has := after.Annotations[infrav1.CreateJournalAnnotation]
	retained := slices.Contains(after.Finalizers, infrav1.MachineFinalizer)
	if before.DeletionTimestamp != nil && (old != next || had != has) {
		return false
	}
	if !writer {
		return had == has && old == next && retained == slices.Contains(before.Finalizers, infrav1.MachineFinalizer)
	}
	// The journal must survive every update, even during deletion. Only release
	// the finalizer during deletion, after the retirement controller's checks.
	if had && !has || !retained && after.DeletionTimestamp == nil && slices.Contains(before.Finalizers, infrav1.MachineFinalizer) {
		return false
	}
	return !has || (strings.TrimSpace(next) != "" && after.Annotations[infrav1.InstanceBindingAnnotation] != "" && (retained || after.DeletionTimestamp != nil))
}

func sameEndpoint(a, b *clusterv1.APIEndpoint) bool {
	return a == b || (a != nil && b != nil && *a == *b)
}

func validBinding(before, after map[string]string, authorized bool, key string) bool {
	old, had := before[key]
	next, has := after[key]
	if had {
		return has && old == next
	}
	return !has || (authorized && strings.TrimSpace(next) != "")
}

// Check the key name, not the DNS prefix. A CAPI annotation's domain can
// refer to the bootstrap provider without containing bootstrap data.
func unsafeMetadata(meta metav1.ObjectMeta) bool {
	for _, fields := range []map[string]string{meta.Annotations, meta.Labels} {
		for key := range fields {
			if _, name, ok := strings.Cut(key, "/"); ok {
				key = name
			}
			normalized := metadataKey.Replace(strings.ToLower(key))
			for _, term := range []string{"credential", "password", "secret", "token", "userdata", "bootstrap", "privatekey", "accesskey", "apikey", "taskbody"} {
				if strings.Contains(normalized, term) {
					return true
				}
			}
		}
	}
	return false
}

var metadataKey = strings.NewReplacer("-", "", "_", "", ".", "")

// Client-side apply stores the pre-pruning manifest verbatim. Check the copy
// against the concrete input schema and never allow nested apply records,
// controller outputs or bindings, even when the corresponding CRD prunes them.
func validApply(annotations map[string]string, resource string) bool {
	raw, found := annotations[corev1.LastAppliedConfigAnnotation]
	if !found {
		return true
	}
	var spec any
	switch resource {
	case "zstackclusters":
		spec = &infrav1.ZStackClusterSpec{}
	case "zstackmachines":
		spec = &infrav1.MachineParameters{}
	case "zstackmachinetemplates":
		spec = &infrav1.ZStackMachineTemplateSpec{}
	default:
		return false
	}
	obj := struct {
		metav1.TypeMeta
		Metadata metav1.ObjectMeta `json:"metadata"`
		Spec     any               `json:"spec"`
	}{Spec: spec}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&obj) != nil || decoder.Decode(new(any)) != io.EOF || obj.Spec == nil || unsafeMetadata(obj.Metadata) {
		return false
	}
	_, nested := obj.Metadata.Annotations[corev1.LastAppliedConfigAnnotation]
	_, binding := obj.Metadata.Annotations[infrav1.InstanceBindingAnnotation]
	_, clusterBinding := obj.Metadata.Annotations[infrav1.ClusterBindingAnnotation]
	cluster, ok := spec.(*infrav1.ZStackClusterSpec)
	_, journal := obj.Metadata.Annotations[infrav1.CreateJournalAnnotation]
	_, nodeUID := obj.Metadata.Annotations[infrav1.NodeUIDAnnotation]
	_, retire := obj.Metadata.Annotations[infrav1.RetireClaimAnnotation]
	return !retire && !nodeUID && !journal && !slices.Contains(obj.Metadata.Finalizers, infrav1.MachineFinalizer) && !nested && !binding && !clusterBinding && len(obj.Metadata.ManagedFields) == 0 && (!ok || cluster.ControlPlaneEndpoint == nil)
}
