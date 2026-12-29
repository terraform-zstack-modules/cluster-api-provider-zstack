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

// ZStackResourcePolicySpec authorizes a single namespace, project and
// release. Additional combinations require explicit independent grants.
// +kubebuilder:validation:XValidation:rule="self.identityRef == oldSelf.identityRef && self.namespaceSelector == oldSelf.namespaceSelector && self.project == oldSelf.project && self.accountUUID == oldSelf.accountUUID",message="grant scope is immutable"
type ZStackResourcePolicySpec struct {
	IdentityRef       SiteReference `json:"identityRef"`
	NamespaceSelector SiteReference `json:"namespaceSelector"`
	// +kubebuilder:validation:Pattern="^[a-zA-Z0-9_.-]+$"
	// +kubebuilder:validation:MaxLength=128
	Project string `json:"project"`
	// +kubebuilder:validation:Pattern="^[0-9a-f]{32}$"
	AccountUUID string `json:"accountUUID"`
	// +kubebuilder:validation:Pattern="^[0-9a-f]{32}$"
	NetworkID string `json:"networkID"`
	// +kubebuilder:validation:Pattern="^[0-9a-f]{32}$"
	ImageID string `json:"imageID"`
	// +kubebuilder:validation:Pattern="^v[0-9]+[.][0-9]+[.][0-9]+$"
	// +kubebuilder:validation:MaxLength=64
	KubernetesVersion string `json:"kubernetesVersion"`
	// NodeQuota counts control plane and worker VMs across all requests.
	// +kubebuilder:validation:Minimum=2
	NodeQuota int32 `json:"nodeQuota"`
	// +kubebuilder:validation:Enum=KubeVIP;ExternalTCP
	EndpointMode string `json:"endpointMode"`
	// Reserved, canonical IPv4 CIDR for this mode.
	// +kubebuilder:validation:MaxLength=18
	// +kubebuilder:validation:MinLength=9
	AddressPool string `json:"addressPool"`
	// +kubebuilder:validation:Enum=Delay
	Retirement     string      `json:"retirement"`
	AllowStopStart bool        `json:"allowStopStart"`
	Enabled        bool        `json:"enabled"`
	ValidUntil     metav1.Time `json:"validUntil"`
}

// +kubebuilder:object:root=true
// +kubebuilder:metadata:annotations="api-approved.kubernetes.io=unapproved, experimental-only"
// +kubebuilder:resource:scope=Cluster
// +kubebuilder:subresource:status

// ZStackResourcePolicy is a site administrator resource.
type ZStackResourcePolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitzero"`
	// +required
	Spec ZStackResourcePolicySpec `json:"spec"`
	// +optional
	Status SiteStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// ZStackResourcePolicyList contains a list of ZStackResourcePolicy objects.
type ZStackResourcePolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []ZStackResourcePolicy `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &ZStackResourcePolicy{}, &ZStackResourcePolicyList{})
		return nil
	})
}
