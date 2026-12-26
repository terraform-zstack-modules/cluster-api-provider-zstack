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

// InstanceBindingAnnotation is reserved on concrete ZStackMachines for the
// controller's immutable scope, owner UIDs and preallocated VM identity.
// Admission must restrict writes before this annotation can be trusted.
const InstanceBindingAnnotation = "infrastructure.cluster.x-k8s.io/zstack-instance-binding"

// NodeUIDAnnotation pins the first verified Node incarnation. CAPI v1beta2
// carries only its name in Machine.status.nodeRef.
const NodeUIDAnnotation = "infrastructure.cluster.x-k8s.io/zstack-node-uid"

// MachineFinalizer and CreateJournalAnnotation fence the first platform write.
// The journal contains no bootstrap data or credential material.
const (
	RetireClaimAnnotation   = "infrastructure.cluster.x-k8s.io/zstack-retire-claim"
	MachineFinalizer        = "infrastructure.cluster.x-k8s.io/zstackmachine"
	CreateJournalAnnotation = "infrastructure.cluster.x-k8s.io/zstack-create-journal"
)

// MachineParameters contains only reusable inputs shared by machines and templates.
// +kubebuilder:validation:XValidation:rule="has(self.offeringID) ? (!has(self.cpu) && !has(self.memoryBytes)) : (has(self.cpu) && has(self.memoryBytes))",message="provide either offeringID or both cpu and memoryBytes"
type MachineParameters struct {
	// +kubebuilder:validation:Pattern="^[^[:space:]]+$"
	ImageID string `json:"imageID"`

	// networkID selects the primary NIC network within the cluster project.
	// +kubebuilder:validation:Pattern="^[^[:space:]]+$"
	NetworkID string `json:"networkID"`

	// +kubebuilder:validation:Minimum=1
	RootDiskGiB int64 `json:"rootDiskGiB"`

	// +kubebuilder:validation:Pattern="^[^[:space:]]+$"
	// +optional
	OfferingID string `json:"offeringID,omitempty"`

	// cpu is the number of virtual CPU cores.
	// +kubebuilder:validation:Minimum=1
	// +optional
	CPU int32 `json:"cpu,omitempty"`

	// +kubebuilder:validation:Minimum=1
	// +optional
	MemoryBytes int64 `json:"memoryBytes,omitempty"`
}

// ZStackMachineSpec adds per-machine output to the cloned parameters.
type ZStackMachineSpec struct {
	MachineParameters `json:",inline"`

	// providerID is published by the machine controller for exact Node matching.
	// +kubebuilder:validation:MinLength=1
	// +optional
	ProviderID string `json:"providerID,omitempty"`
}

// ZStackMachineStatus defines the observed state of ZStackMachine.
type ZStackMachineStatus struct {
	// initialization reports provisioning with known identity and addresses.
	// +optional
	Initialization InitializationStatus `json:"initialization,omitempty,omitzero"`

	// +optional
	Addresses clusterv1.MachineAddresses `json:"addresses,omitempty"`

	// +optional
	FailureDomain string `json:"failureDomain,omitempty"`

	// vmUUID is the observed identity, never the authoritative instance binding.
	// +optional
	VMUUID string `json:"vmUUID,omitempty"`

	// +optional
	Operation *OperationReceipt `json:"operation,omitempty"`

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

// ZStackMachine is the Schema for the zstackmachines API
type ZStackMachine struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines the desired state of ZStackMachine
	// +required
	Spec ZStackMachineSpec `json:"spec"`

	// status defines the observed state of ZStackMachine
	// +optional
	Status ZStackMachineStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// ZStackMachineList contains a list of ZStackMachine
type ZStackMachineList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []ZStackMachine `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &ZStackMachine{}, &ZStackMachineList{})
		return nil
	})
}
