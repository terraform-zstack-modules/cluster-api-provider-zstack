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
	"strings"
	"testing"

	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

const (
	primaryUUID     = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	replacementUUID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func linkedNode(uuid string) (NodeEvidence, corev1.Node) {
	b := c.Binding{Scope: c.Scope{Namespace: "team-a", ConnectionID: "connection-a", Project: "project-a", Platform: c.Cloud}, VMUUID: uuid, MachineUID: "machine-" + uuid, ClusterUID: "cluster-a"}
	id := "zstack://cloud/" + uuid
	m := &clusterv1.Machine{}
	m.Name = "worker"
	m.Namespace = b.Scope.Namespace
	m.Spec.ClusterName = "demo"
	m.Spec.ProviderID = id
	m.Status.NodeRef.Name = "node-" + uuid
	m.UID = "machine-" + types.UID(uuid)
	n := corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: m.Status.NodeRef.Name, UID: "node-" + types.UID(uuid)}}
	n.Annotations = map[string]string{clusterv1.ClusterNameAnnotation: m.Spec.ClusterName, clusterv1.ClusterNamespaceAnnotation: m.Namespace, clusterv1.MachineAnnotation: m.Name}
	n.Spec.ProviderID = id
	n.Status.Addresses = []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "192.0.2.44"}}
	return NodeEvidence{Operation: c.Operation{Action: c.Create, ID: "create-a", Binding: b}, Instance: c.Instance{Binding: b, Protected: true, State: c.Present, Addresses: []string{n.Status.Addresses[0].Address}}, Machine: m, InfrastructureID: id}, n
}

func TestProviderID(t *testing.T) {
	g := NewWithT(t)
	e, n := linkedNode(primaryUUID)
	b := e.Operation.Binding
	g.Expect(ProviderID(b)).To(Equal(n.Spec.ProviderID))
	b.Scope.Platform = c.ZSvirt
	g.Expect(ProviderID(b)).To(Equal("zstack://zsvirt/" + primaryUUID))
	b.Scope.Platform = "unsupported-platform"
	g.Expect(ProviderID(b)).To(BeEmpty())
	b.Scope.Platform = c.Cloud
	for _, value := range []string{"", strings.ToUpper(primaryUUID), " " + primaryUUID, primaryUUID[:31], "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"} {
		b.VMUUID = value
		g.Expect(ProviderID(b)).To(BeEmpty())
	}
}

func TestNodeIdentityFailures(t *testing.T) {
	for reason, change := range map[string]func(*NodeEvidence, *corev1.Node){
		"InstanceIdentityMismatch": func(e *NodeEvidence, _ *corev1.Node) { e.Instance.Binding.Scope.ConnectionID = "other-connection" },
		"InfrastructureIDMismatch": func(e *NodeEvidence, _ *corev1.Node) { e.InfrastructureID = "" },
		"NodeProviderIDMissing":    func(_ *NodeEvidence, n *corev1.Node) { n.Spec.ProviderID = "" },
		"NodeProviderIDMismatch":   func(_ *NodeEvidence, n *corev1.Node) { n.Spec.ProviderID += " " },
		"MetadataIdentityMismatch": func(_ *NodeEvidence, n *corev1.Node) { n.Name = "node-" + replacementUUID },
		"MachineProviderIDMissing": func(e *NodeEvidence, _ *corev1.Node) { e.Machine.Spec.ProviderID = "" },
		"MachineProviderIDMismatch": func(e *NodeEvidence, _ *corev1.Node) {
			e.Machine.Spec.ProviderID = strings.ToUpper(e.Machine.Spec.ProviderID)
		},
		"NodeRefMissing":  func(e *NodeEvidence, _ *corev1.Node) { e.Machine.Status.NodeRef.Name = "" },
		"NodeRefMismatch": func(e *NodeEvidence, _ *corev1.Node) { e.Machine.Status.NodeRef.Name = "stale" },
		"NodeDeleting":    func(_ *NodeEvidence, n *corev1.Node) { n.DeletionTimestamp = new(metav1.Now()) },
		"NodeUIDMissing":  func(_ *NodeEvidence, n *corev1.Node) { n.UID = "" },
		"NodeUIDChanged":  func(e *NodeEvidence, _ *corev1.Node) { e.PinnedUID = "previous" },
		"NodeOwnerMismatch": func(_ *NodeEvidence, n *corev1.Node) {
			n.Annotations[clusterv1.MachineAnnotation] = "other-worker"
		},
		"NodeAddressMismatch": func(_ *NodeEvidence, n *corev1.Node) { n.Status.Addresses = nil },
	} {
		t.Run(reason, func(t *testing.T) {
			g := NewWithT(t)
			e, n := linkedNode(primaryUUID)
			change(&e, &n)
			uid, got := e.Verify([]corev1.Node{n})
			g.Expect(uid).To(BeEmpty())
			g.Expect(got).To(Equal(reason))
		})
	}
}

func TestMissingAssociation(t *testing.T) {
	g := NewWithT(t)
	for _, key := range []string{clusterv1.ClusterNameAnnotation, clusterv1.ClusterNamespaceAnnotation, clusterv1.MachineAnnotation} {
		e, n := linkedNode(primaryUUID)
		delete(n.Annotations, key)
		uid, reason := e.Verify([]corev1.Node{n})
		g.Expect(uid).To(BeEmpty())
		g.Expect(reason).To(Equal("NodeOwnerMismatch"))
	}
}

func TestReplacementDoesNotAdoptPreviousNode(t *testing.T) {
	g := NewWithT(t)
	old, previous := linkedNode(primaryUUID)
	next, current := linkedNode(replacementUUID)
	g.Expect(old.InfrastructureID).NotTo(Equal(next.InfrastructureID))
	g.Expect(old.Machine.UID).NotTo(Equal(next.Machine.UID))
	uid, reason := next.Verify(nil)
	g.Expect(uid).To(BeEmpty())
	g.Expect(reason).To(Equal("NodeNotFound"))
	for _, nodes := range [][]corev1.Node{{previous}, {previous, current}, {current, previous}} {
		uid, reason = next.Verify(nodes)
		g.Expect(uid).To(BeEmpty())
		g.Expect(reason).To(Equal("NodeAddressConflict"))
	}
	previous.Status.Addresses[0].Address = "192.0.2.45"
	uid, reason = next.Verify([]corev1.Node{previous, current})
	g.Expect(reason).To(Equal(VerifiedNode))
	g.Expect(uid).To(Equal(current.UID))
	next.PinnedUID = uid
	uid, reason = next.Verify([]corev1.Node{current})
	g.Expect(uid).To(Equal(current.UID))
	g.Expect(reason).To(Equal(VerifiedNode))
}

func TestVerifySelectedWorkerOnly(t *testing.T) {
	e, n := linkedNode(primaryUUID)
	e.PinnedUID = n.UID
	m := e.Machine
	now := metav1.Now()
	m.DeletionTimestamp = &now
	m.Annotations = map[string]string{RetirementHook: string(m.UID)}
	m.Finalizers = []string{clusterv1.MachineFinalizer}
	nodes := []corev1.Node{n}
	if uid, result := e.VerifyRetiringWorker(nodes); uid != n.UID || result != VerifiedNode {
		t.Fatal("original retiring Worker denied")
	}
	if _, result := e.Verify(nodes); result == VerifiedNode {
		t.Fatal("ordinary verification accepted deletion")
	}
	for _, change := range []func(*NodeEvidence){
		func(v *NodeEvidence) { v.PinnedUID = "" },
		func(v *NodeEvidence) { v.Machine.DeletionTimestamp = nil },
		func(v *NodeEvidence) { v.Machine.Finalizers = nil },
		func(v *NodeEvidence) { v.Machine.Labels = map[string]string{clusterv1.MachineControlPlaneLabel: ""} },
		func(v *NodeEvidence) { v.Machine.Annotations[RetirementHook] = "wrong-machine-uid" },
		func(v *NodeEvidence) { v.Machine.Annotations[clusterv1.PausedAnnotation] = "" },
		func(v *NodeEvidence) { v.Machine.Annotations[clusterv1.ManagedByAnnotation] = "external" },
	} {
		bad := e
		bad.Machine = e.Machine.DeepCopy()
		change(&bad)
		if _, result := bad.VerifyRetiringWorker(nodes); result == VerifiedNode {
			t.Fatal("foreign or inactive hook")
		}
	}
}
