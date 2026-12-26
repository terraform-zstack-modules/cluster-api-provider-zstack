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

// ZStackMachineTemplateSpec is versioned by creating a replacement template.
// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="create a new template instead of changing machine parameters"
type ZStackMachineTemplateSpec struct {
	Template ZStackMachineTemplateResource `json:"template"`
}

// ZStackMachineTemplateResource excludes per-instance metadata, outputs and status.
type ZStackMachineTemplateResource struct {
	Spec MachineParameters `json:"spec"`
}

// +kubebuilder:object:root=true
// +kubebuilder:metadata:labels="cluster.x-k8s.io/v1beta2=v1alpha1"
// +kubebuilder:metadata:annotations="api-approved.kubernetes.io=unapproved, experimental-only"

// ZStackMachineTemplate is the Schema for the zstackmachinetemplates API
type ZStackMachineTemplate struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines the desired state of ZStackMachineTemplate
	// +required
	Spec ZStackMachineTemplateSpec `json:"spec"`
}

// +kubebuilder:object:root=true

// ZStackMachineTemplateList contains a list of ZStackMachineTemplate
type ZStackMachineTemplateList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []ZStackMachineTemplate `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &ZStackMachineTemplate{}, &ZStackMachineTemplateList{})
		return nil
	})
}
