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
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

// ProviderID formats only the canonical preallocated UUID. Never normalize
// kubelet-reported bytes or accept an IP, VM name or alias as an identifier.
func ProviderID(b c.Binding) string {
	if (b.Scope.Platform != c.Cloud && b.Scope.Platform != c.ZSvirt) || !compactUUID.MatchString(b.VMUUID) {
		return ""
	}
	return "zstack://" + string(b.Scope.Platform) + "/" + b.VMUUID
}

// NodeEvidence must be reconstructed from the protected binding, a fresh
// platform lookup, the current infrastructure object and the CAPI Machine.
type NodeEvidence struct {
	Operation        c.Operation
	Instance         c.Instance
	Machine          *clusterv1.Machine
	InfrastructureID string
	PinnedUID        types.UID
}

const VerifiedNode = "IdentityVerified"

// Verify returns a UID only on success. Name, annotations and addresses can
// disprove a match but cannot establish one without the exact providerID.
func (e NodeEvidence) Verify(nodes []corev1.Node) (types.UID, string) {
	return e.verify(nodes, false)
}

const RetirementHook = clusterv1.PreTerminateDeleteHookAnnotationPrefix + "/capz-retirement"

// RetiringWorker narrows a previously authorized retirement to the one
// Machine held by CAPI. It cannot establish an authorization on its own.
func RetiringWorker(m *clusterv1.Machine) bool {
	if m == nil || m.UID == "" || m.DeletionTimestamp == nil || !slices.Contains(m.Finalizers, clusterv1.MachineFinalizer) || m.Annotations[RetirementHook] != string(m.UID) {
		return false
	}
	_, cp := m.Labels[clusterv1.MachineControlPlaneLabel]
	_, paused := m.Annotations[clusterv1.PausedAnnotation]
	_, external := m.Annotations[clusterv1.ManagedByAnnotation]
	return !cp && !paused && !external
}

func (e NodeEvidence) VerifyRetiringWorker(nodes []corev1.Node) (types.UID, string) {
	if e.PinnedUID == "" || !RetiringWorker(e.Machine) {
		return "", "InstanceIdentityMismatch"
	}
	return e.verify(nodes, true)
}

func (e NodeEvidence) verify(nodes []corev1.Node, retiring bool) (types.UID, string) {
	b := e.Operation.Binding
	id := ProviderID(b)
	m := e.Machine
	if id == "" || e.Operation.Check(b.Scope, c.Create) != c.NoFailure || e.Instance.Binding != b || !e.Instance.Protected || e.Instance.State != c.Present ||
		m == nil || m.Namespace != b.Scope.Namespace || string(m.UID) != b.MachineUID || m.DeletionTimestamp != nil && !retiring {
		return "", "InstanceIdentityMismatch"
	}
	if e.InfrastructureID != id {
		return "", "InfrastructureIDMismatch"
	}
	n, reason := e.candidate(nodes, id)
	if reason != "" {
		return "", reason
	}
	if m.Spec.ProviderID == "" {
		return "", "MachineProviderIDMissing"
	}
	if m.Spec.ProviderID != id {
		return "", "MachineProviderIDMismatch"
	}
	if !m.Status.NodeRef.IsDefined() {
		return "", "NodeRefMissing"
	}
	if m.Status.NodeRef.Name != n.Name {
		return "", "NodeRefMismatch"
	}
	if n.DeletionTimestamp != nil {
		return "", "NodeDeleting"
	}
	if strings.TrimSpace(string(n.UID)) == "" {
		return "", "NodeUIDMissing"
	}
	if e.PinnedUID != "" && e.PinnedUID != n.UID {
		return "", "NodeUIDChanged"
	}
	if !matchesOwner(n, m) {
		return "", "NodeOwnerMismatch"
	}
	if !hasVMAddress(n, e.Instance.Addresses) {
		return "", "NodeAddressMismatch"
	}
	return n.UID, VerifiedNode
}

// The v0.1 CABPK template renders both node name and kubelet provider-id
// from v1.instance_id. Reject disagreement even if NodeRef is not set yet.
func (e NodeEvidence) candidate(nodes []corev1.Node, id string) (*corev1.Node, string) {
	expected := "node-" + e.Operation.Binding.VMUUID
	var match *corev1.Node
	var missing, wrong, reused bool
	for i := range nodes {
		n := &nodes[i]
		if n.Spec.ProviderID == id {
			if match != nil {
				return nil, "DuplicateProviderID"
			}
			match = n
			continue
		}
		if n.Name == expected || n.Name == e.Machine.Status.NodeRef.Name {
			missing = missing || n.Spec.ProviderID == ""
			wrong = wrong || n.Spec.ProviderID != ""
		}
		reused = reused || hasVMAddress(n, e.Instance.Addresses)
	}
	switch {
	case missing:
		return nil, "NodeProviderIDMissing"
	case wrong:
		return nil, "NodeProviderIDMismatch"
	case reused:
		return nil, "NodeAddressConflict"
	case match == nil:
		return nil, "NodeNotFound"
	case match.Name != expected:
		return nil, "MetadataIdentityMismatch"
	}
	return match, ""
}

func hasVMAddress(node *corev1.Node, addresses []string) bool {
	for _, a := range node.Status.Addresses {
		if a.Type == corev1.NodeInternalIP && a.Address != "" && slices.Contains(addresses, a.Address) {
			return true
		}
	}
	return false
}

// CAPI v1.15.1 GetManagedAnnotations always supplies these three keys
// when associating the Node. NodeRef alone names no particular incarnation.
func matchesOwner(node *corev1.Node, m *clusterv1.Machine) bool {
	for key, want := range map[string]string{clusterv1.ClusterNameAnnotation: m.Spec.ClusterName, clusterv1.ClusterNamespaceAnnotation: m.Namespace, clusterv1.MachineAnnotation: m.Name} {
		if got, present := node.Annotations[key]; !present || got != want {
			return false
		}
	}
	return true
}
