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

// SiteReference pins the original object even if its name is reused.
type SiteReference struct {
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern="^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$"
	Name string `json:"name"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	UID string `json:"uid"`
}

// SiteStatus reports validation only. It is never used as a write grant.
type SiteStatus struct {
	// +kubebuilder:validation:Minimum=1
	ObservedGeneration int64 `json:"observedGeneration"`
	// +kubebuilder:validation:Enum=Validated;Denied;Expired;Unavailable
	Reason string `json:"reason"`
}

// ZStackClusterIdentitySpec binds a single backend. Both Secrets live in
// the protected manager namespace, never in the applicant namespace.
// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="register a new identity for another connection"
// +kubebuilder:validation:XValidation:rule="self.credential.name != self.ca.name",message="use separate credential and CA Secrets"
type ZStackClusterIdentitySpec struct {
	Platform Platform `json:"platform"`
	// +kubebuilder:validation:Pattern="^https://[^/@?#[:space:]]+$"
	// +kubebuilder:validation:MaxLength=512
	Endpoint string `json:"endpoint"`
	// +kubebuilder:validation:Pattern="^[0-9]+([.][0-9]+){2,3}$"
	// +kubebuilder:validation:MaxLength=64
	ServerVersion string        `json:"serverVersion"`
	Credential    SiteReference `json:"credential"`
	CA            SiteReference `json:"ca"`
	// An in-place trust change requires a new registration.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	CAResourceVersion string `json:"caResourceVersion"`
}

// +kubebuilder:object:root=true
// +kubebuilder:metadata:annotations="api-approved.kubernetes.io=unapproved, experimental-only"
// +kubebuilder:resource:scope=Cluster
// +kubebuilder:subresource:status

// ZStackClusterIdentity is a site administrator resource.
type ZStackClusterIdentity struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitzero"`
	// +required
	Spec ZStackClusterIdentitySpec `json:"spec"`
	// +optional
	Status SiteStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// ZStackClusterIdentityList contains a list of ZStackClusterIdentity objects.
type ZStackClusterIdentityList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []ZStackClusterIdentity `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &ZStackClusterIdentity{}, &ZStackClusterIdentityList{})
		return nil
	})
}
