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
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
)

// ClusterFinalizer retains the infrastructure object until dependent machines
// and any provider-owned endpoint have been accounted for.
const ClusterFinalizer = "infrastructure.cluster.x-k8s.io/zstackcluster"

// ClusterBindingAnnotation pins the authenticated scope and endpoint to the
// owning Cluster UID. Only the provider can create this immutable record.
const ClusterBindingAnnotation = "infrastructure.cluster.x-k8s.io/zstack-cluster-binding"

// Platform selects the connection backend.
// +kubebuilder:validation:Enum=cloud;zsvirt
type Platform string

const (
	PlatformCloud  Platform = "cloud"
	PlatformZSVirt Platform = "zsvirt"
)

// EndpointPolicy determines who publishes the API address.
// +kubebuilder:validation:Enum=external;managed
type EndpointPolicy string

const (
	// EndpointExternal reads the address from the owning Cluster.
	EndpointExternal EndpointPolicy = "external"
	// EndpointManaged delegates allocation to the provider, including the
	// prototype's reserved first control plane address.
	EndpointManaged EndpointPolicy = "managed"
)

// ZStackClusterSpec defines the desired state of ZStackCluster.
// +kubebuilder:validation:XValidation:rule="!has(self.controlPlaneEndpoint) || self.endpointPolicy == 'managed'",message="external endpoints belong on the owning Cluster"
// +kubebuilder:validation:XValidation:rule="!has(self.controlPlaneEndpoint) || (has(self.controlPlaneEndpoint.host) && has(self.controlPlaneEndpoint.port))",message="endpoint requires both host and port"
type ZStackClusterSpec struct {
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="platform is immutable"
	Platform Platform `json:"platform"`

	// connectionSecret names a credential Secret in this namespace.
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern="^[a-z0-9]([-a-z0-9]*[a-z0-9])?([.][a-z0-9]([-a-z0-9]*[a-z0-9])?)*$"
	ConnectionSecret string `json:"connectionSecret"`

	// +kubebuilder:validation:Pattern="^[^[:space:]]+$"
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="project is immutable"
	Project string `json:"project"`

	// networkID references the node network in the selected project.
	// +kubebuilder:validation:Pattern="^[^[:space:]]+$"
	NetworkID string `json:"networkID"`

	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="endpoint ownership is immutable"
	EndpointPolicy EndpointPolicy `json:"endpointPolicy"`

	// controlPlaneEndpoint is published by the provider after reservation.
	// +optional
	ControlPlaneEndpoint *clusterv1.APIEndpoint `json:"controlPlaneEndpoint,omitempty"`
}

// InitializationStatus reports one-time provisioning independently of health.
type InitializationStatus struct {
	// +optional
	Provisioned *bool `json:"provisioned,omitempty"`
}

// VerifiedScope records non-secret identifiers established by the controller.
// The namespace is that of the owning ZStackCluster.
type VerifiedScope struct {
	Platform Platform `json:"platform"`
	// +kubebuilder:validation:MinLength=1
	ConnectionID string `json:"connectionID"`
	// +kubebuilder:validation:MinLength=1
	Project string `json:"project"`
}

// OperationReceipt reports progress without carrying request or response bodies.
// It is an observation, never authorization to modify a resource.
type OperationReceipt struct {
	// +kubebuilder:validation:MinLength=1
	Type string `json:"type"`
	// +kubebuilder:validation:MinLength=1
	ID string `json:"id"`
	// +optional
	TaskID string `json:"taskID,omitempty"`
	// +kubebuilder:validation:MinLength=1
	Phase              string      `json:"phase"`
	LastTransitionTime metav1.Time `json:"lastTransitionTime"`
}

// ZStackClusterStatus defines the observed state of ZStackCluster.
type ZStackClusterStatus struct {
	// initialization reports network and endpoint prerequisites, independent of API server health.
	// +optional
	Initialization InitializationStatus `json:"initialization,omitempty,omitzero"`

	// +listType=map
	// +listMapKey=name
	// +optional
	FailureDomains []clusterv1.FailureDomain `json:"failureDomains,omitempty"`

	// +optional
	VerifiedScope *VerifiedScope `json:"verifiedScope,omitempty"`

	// +optional
	Operation *OperationReceipt `json:"operation,omitempty"`

	// ownedEndpointID identifies only a provider-created endpoint.
	// +optional
	OwnedEndpointID string `json:"ownedEndpointID,omitempty"`

	// conditions summarize the latest observations.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:metadata:labels="cluster.x-k8s.io/v1beta2=v1alpha1"
// +kubebuilder:metadata:annotations="api-approved.kubernetes.io=unapproved, experimental-only"
// +kubebuilder:subresource:status

// ZStackCluster is the Schema for the zstackclusters API
type ZStackCluster struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines the desired state of ZStackCluster
	// +required
	Spec ZStackClusterSpec `json:"spec"`

	// status defines the observed state of ZStackCluster
	// +optional
	Status ZStackClusterStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// ZStackClusterList contains a list of ZStackCluster
type ZStackClusterList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []ZStackCluster `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &ZStackCluster{}, &ZStackClusterList{})
		return nil
	})
}
