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

package controller

import (
	"context"
	"errors"
	"fmt"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/types"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
)

const otherFinalizer = "example.test/keep"

type endpointFake struct {
	record        EndpointEvidence
	denied, lost  bool
	reads, writes int
	onInspect     func()
}

func (e *endpointFake) Inspect(_ context.Context, b cluster.Binding, id types.UID) (EndpointEvidence, error) {
	e.reads++
	if e.denied {
		return EndpointEvidence{}, errors.New("sensitive server error")
	}
	if e.onInspect != nil {
		e.onInspect()
	}
	return e.record, nil
}
func (e *endpointFake) ReleaseOnce(_ context.Context, record EndpointEvidence) error {
	Expect(record).To(Equal(e.record))
	Expect(record.BindingID).NotTo(Equal(record.Binding.ReservationID))
	e.writes++
	e.record.Pending = true
	if e.lost {
		return context.DeadlineExceeded
	}
	return nil
}

// An unrelated finalizer keeps the deleting resource observable after our
// own finalizer is removed. No resource in this fixture needs a cloud login.
func deletingCluster(policy infrav1.EndpointPolicy) (*clusterCase, *endpointFake) {
	GinkgoHelper()
	h := &clusterCase{infra: &infrav1.ZStackCluster{ObjectMeta: testMeta(), Spec: clusterSpec(policy)}}
	h.reconciler = &ZStackClusterReconciler{Client: k8sClient, APIReader: k8sClient}
	Expect(k8sClient.Create(ctx, h.infra)).To(Succeed())
	h.req = ctrl.Request{NamespacedName: client.ObjectKeyFromObject(h.infra)}
	DeferCleanup(func() {
		h.refresh()
		h.infra.Finalizers = nil
		Expect(k8sClient.Update(ctx, h.infra)).To(Succeed())
		Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, h.infra))).To(Succeed())
	})
	h.owner = &clusterv1.Cluster{ObjectMeta: testMeta(), Spec: clusterv1.ClusterSpec{
		InfrastructureRef:    clusterv1.ContractVersionedObjectReference{APIGroup: infrav1.GroupVersion.Group, Kind: clusterKind, Name: h.infra.Name},
		ControlPlaneEndpoint: clusterv1.APIEndpoint{Host: "192.0.2.44", Port: 6443},
	}}
	persist(h.owner)
	Expect(controllerutil.SetOwnerReference(h.owner, h.infra, k8sClient.Scheme())).To(Succeed())
	scope := c.Scope{Namespace: h.infra.Namespace, Platform: c.Cloud, ConnectionID: "deletion-cloud", Project: h.infra.Spec.Project}
	b := cluster.Binding{Policy: policy, Endpoint: h.owner.Spec.ControlPlaneEndpoint, Key: network.Key{Scope: scope, ClusterUID: string(h.owner.UID), NetworkID: h.infra.Spec.NetworkID}}
	if policy == infrav1.EndpointManaged {
		b.ReservationID = "borrowed"
		h.infra.Spec.ControlPlaneEndpoint = &b.Endpoint
	}
	raw, err := b.Encode()
	Expect(err).NotTo(HaveOccurred())
	h.infra.Annotations = map[string]string{infrav1.ClusterBindingAnnotation: raw}
	h.infra.Finalizers = []string{ClusterFinalizer, otherFinalizer}
	Expect(k8sClient.Update(ctx, h.infra)).To(Succeed())
	Expect(k8sClient.Delete(ctx, h.infra)).To(Succeed())
	h.refresh()
	return h, &endpointFake{record: EndpointEvidence{Binding: b, InfrastructureUID: h.infra.UID, BindingID: "self-created-binding", CreationVerified: true}}
}

func expectHeld(h *clusterCase, reason string) {
	GinkgoHelper()
	Expect(h.run().RequeueAfter).To(Equal(clusterRetry))
	Expect(h.infra.Finalizers).To(ContainElements(ClusterFinalizer, otherFinalizer))
	condition := meta.FindStatusCondition(h.infra.Status.Conditions, clusterv1.ReadyCondition)
	Expect(condition).NotTo(BeNil())
	Expect(condition.Reason).To(Equal(reason))
	Expect(condition.Message).To(BeEmpty())
}

func attachedMachine(h *clusterCase) *clusterv1.Machine {
	GinkgoHelper()
	m := &clusterv1.Machine{ObjectMeta: testMeta(), Spec: clusterv1.MachineSpec{
		ClusterName:       h.owner.Name,
		InfrastructureRef: clusterv1.ContractVersionedObjectReference{APIGroup: infrav1.GroupVersion.Group, Kind: "ZStackMachine", Name: "child-infra"},
		Bootstrap:         clusterv1.Bootstrap{DataSecretName: new("synthetic-bootstrap")},
	}}
	Expect(k8sClient.Create(ctx, m)).To(Succeed())
	DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, m))).To(Succeed()) })
	return m
}

var _ = Describe("Cluster deletion", func() {
	It("keeps the external address even when an identical owned address is in the inventory", func() {
		h, e := deletingCluster(infrav1.EndpointExternal)
		h.reconciler.Endpoints = e
		before := h.infra.DeepCopy()
		h.run()
		Expect(h.infra.Finalizers).To(ConsistOf(otherFinalizer))
		Expect(h.infra.Spec).To(Equal(before.Spec))
		Expect(e.reads).To(BeZero())
		Expect(e.writes).To(BeZero())
	})

	It("waits for a pending task, CAPI machine and orphaned VM binding before detaching a borrowed reservation", func() {
		h, _ := deletingCluster(infrav1.EndpointManaged)
		before := h.infra.DeepCopy()
		h.infra.Status.Operation = receipt()
		h.infra.Status.Operation.Phase = "Unknown"
		Expect(k8sClient.Status().Update(ctx, h.infra)).To(Succeed())
		expectHeld(h, pendingOperation)
		h.infra.Status.Operation = receipt()
		Expect(k8sClient.Status().Update(ctx, h.infra)).To(Succeed())
		m := attachedMachine(h)
		expectHeld(h, machinesRemain)
		vm := &infrav1.ZStackMachine{ObjectMeta: testMeta(), Spec: infrav1.ZStackMachineSpec{MachineParameters: machineParameters()}}
		vm.Annotations = map[string]string{infrav1.InstanceBindingAnnotation: fmt.Sprintf(`{"clusterUID":%q,"infrastructureClusterUID":%q}`, h.owner.UID, h.infra.UID)}
		Expect(k8sClient.Create(ctx, vm)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, vm))).To(Succeed()) })
		Expect(k8sClient.Delete(ctx, m)).To(Succeed())
		expectHeld(h, machinesRemain)
		Expect(k8sClient.Delete(ctx, vm)).To(Succeed())
		h.run()
		Expect(h.infra.Finalizers).To(ConsistOf(otherFinalizer))
		Expect(h.infra.Spec).To(Equal(before.Spec))
		Expect(h.infra.Annotations).To(Equal(before.Annotations))
	})

	It("never authorizes a release from status alone", func() {
		h, _ := deletingCluster(infrav1.EndpointManaged)
		h.infra.Status.OwnedEndpointID = "unverified"
		Expect(k8sClient.Status().Update(ctx, h.infra)).To(Succeed())
		expectHeld(h, unknownEndpoint)
	})
	It("rejects incomplete, foreign or ambiguous inventory and survives loss of a release response", func() {
		h, e := deletingCluster(infrav1.EndpointManaged)
		h.reconciler.Endpoints = e
		verified := e.record
		e.denied = true
		expectHeld(h, checkFailed)
		e.denied = false
		e.record.CreationVerified = false
		expectHeld(h, unknownEndpoint)
		e.record = verified
		e.record.Binding.Key.Scope.ConnectionID = "different"
		expectHeld(h, unknownEndpoint)
		e.record = verified
		e.record.Backends = 1
		expectHeld(h, "WaitingForBackends")
		Expect(e.writes).To(BeZero())
		e.record = verified
		e.lost = true
		expectHeld(h, "EndpointReleaseUnknown")
		h.reconciler = &ZStackClusterReconciler{Client: k8sClient, APIReader: k8sClient, Endpoints: e}
		expectHeld(h, releasePending)
		Expect(e.writes).To(Equal(1))
		e.record.Pending = false
		e.record.Released = true
		h.run()
		h.run()
		Expect(h.infra.Finalizers).To(ConsistOf(otherFinalizer))
		Expect(e.writes).To(Equal(1))
	})
	It("requires readback even after successful dispatch", func() {
		h, e := deletingCluster(infrav1.EndpointManaged)
		h.reconciler.Endpoints = e
		expectHeld(h, releasePending)
		Expect(e.writes).To(Equal(1))
		e.record.Pending = false
		e.record.Released = true
		h.run()
		Expect(h.infra.Finalizers).To(ConsistOf(otherFinalizer))
	})
	It("rereads dependencies after checking the endpoint", func() {
		h, e := deletingCluster(infrav1.EndpointManaged)
		h.reconciler.Endpoints = e
		e.onInspect = func() { attachedMachine(h) }
		expectHeld(h, machinesRemain)
		Expect(e.writes).To(BeZero())
	})
	It("stops if the protected parent disappears or its binding is missing", func() {
		h, e := deletingCluster(infrav1.EndpointManaged)
		h.reconciler.Endpoints = e
		ref := h.infra.OwnerReferences
		h.infra.OwnerReferences = nil
		Expect(k8sClient.Update(ctx, h.infra)).To(Succeed())
		expectHeld(h, unknownEndpoint)
		h.infra.OwnerReferences = ref
		delete(h.infra.Annotations, infrav1.ClusterBindingAnnotation)
		Expect(k8sClient.Update(ctx, h.infra)).To(Succeed())
		expectHeld(h, unknownEndpoint)
		Expect(e.reads).To(BeZero())
		Expect(e.writes).To(BeZero())
	})
	It("stops when the owner pauses during inspection", func() {
		h, e := deletingCluster(infrav1.EndpointManaged)
		h.reconciler.Endpoints = e
		e.onInspect = func() {
			h.owner.Spec.Paused = new(true)
			Expect(k8sClient.Update(ctx, h.owner)).To(Succeed())
		}
		Expect(h.run().RequeueAfter).To(Equal(clusterRetry))
		Expect(h.infra.Finalizers).To(ContainElement(ClusterFinalizer))
		Expect(e.writes).To(BeZero())
	})
})
