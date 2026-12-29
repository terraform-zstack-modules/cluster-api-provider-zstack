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

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

const (
	RequestOwnerAnnotation = "infrastructure.cluster.x-k8s.io/request-owner"
	RequestFinalizer       = "infrastructure.cluster.x-k8s.io/zstackclusterrequest"
)

// ZStackClusterRequestSpec has no credential, approval, address or script fields.
// Preserve unknown keys here until strict admission can explicitly reject them.
// +kubebuilder:pruning:PreserveUnknownFields
// +kubebuilder:validation:XValidation:rule="self.identityRef == oldSelf.identityRef && self.policyRef == oldSelf.policyRef && self.kubernetesVersion == oldSelf.kubernetesVersion",message="only worker count can change"
type ZStackClusterRequestSpec struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	IdentityRef string `json:"identityRef"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	PolicyRef string `json:"policyRef"`
	// +kubebuilder:validation:Pattern="^v[0-9]+[.][0-9]+[.][0-9]+$"
	// +kubebuilder:validation:MaxLength=64
	KubernetesVersion string `json:"kubernetesVersion"`
	// +kubebuilder:validation:Enum=1
	ControlPlaneReplicas int32 `json:"controlPlaneReplicas"`
	// +kubebuilder:validation:Minimum=1
	WorkerReplicas int32 `json:"workerReplicas"`
}

// ZStackClusterRequestStatus is an observation, never an authorization input.
type ZStackClusterRequestStatus struct {
	// +kubebuilder:validation:Minimum=1
	ObservedGeneration int64 `json:"observedGeneration"`
	// +kubebuilder:validation:Enum=Pending;Provisioning;Ready;Degraded;Blocked;Deleting
	Phase string `json:"phase"`
	// +kubebuilder:validation:Pattern="^[A-Za-z][A-Za-z0-9]{0,63}$"
	Reason string `json:"reason"`
	// +optional
	ClusterUID string `json:"clusterUID,omitempty"`
	// +optional
	InfrastructureUID string `json:"infrastructureUID,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:metadata:annotations="api-approved.kubernetes.io=unapproved, experimental-only"
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Reason",type=string,JSONPath=`.status.reason`

// ZStackClusterRequest expresses one cluster's lifecycle in a tenant namespace.
type ZStackClusterRequest struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitzero"`
	// +required
	Spec ZStackClusterRequestSpec `json:"spec"`
	// +optional
	Status ZStackClusterRequestStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// ZStackClusterRequestList contains ZStackClusterRequest objects.
type ZStackClusterRequestList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []ZStackClusterRequest `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &ZStackClusterRequest{}, &ZStackClusterRequestList{})
		return nil
	})
}
