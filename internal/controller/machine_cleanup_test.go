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
	"encoding/json"
	"errors"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

type cleanupFixture struct {
	observed                    vm.CleanupEvidence
	reads, isolations, removals int
	timeout                     bool
	duringRead                  func()
}

func newCleanupFixture(h *machineCase) *cleanupFixture {
	GinkgoHelper()
	record, err := decodeRecord(h.obj)
	Expect(err).NotTo(HaveOccurred())
	Expect(record.Delivery).To(Equal(vm.DeliveryVersion{SecretUID: h.secret.UID, ResourceVersion: h.secret.ResourceVersion, Channel: vm.UserData}))
	d := vm.Delivery{Create: h.cloud.operation, Version: record.Delivery, NetworkID: h.obj.Spec.NetworkID, ImageID: h.obj.Spec.ImageID}
	stub := &cleanupFixture{observed: vm.CleanupEvidence{Delivery: d, Protected: true, Platform: vm.CopyReadable, Guest: vm.CopyReadable}}
	h.r.Cleanup = stub
	return stub
}

func (s *cleanupFixture) Inspect(_ context.Context, d vm.Delivery) (vm.CleanupEvidence, error) {
	Expect(d).To(Equal(s.observed.Delivery))
	s.reads++
	if s.duringRead != nil {
		s.duringRead()
	}
	return s.observed, nil
}
func (s *cleanupFixture) Isolate(_ context.Context, d vm.Delivery) error {
	Expect(d).To(Equal(s.observed.Delivery))
	s.isolations++
	return nil
}
func (s *cleanupFixture) Revoke(_ context.Context, d vm.Delivery) error {
	Expect(d).To(Equal(s.observed.Delivery))
	s.removals++
	if s.timeout {
		return errors.New("sensitive-timeout-marker")
	}
	return nil
}
func expectCleanup(h *machineCase, reason string, status metav1.ConditionStatus) {
	GinkgoHelper()
	cond := meta.FindStatusCondition(h.obj.Status.Conditions, BootstrapCleanupComplete)
	Expect(cond).NotTo(BeNil())
	Expect(cond.Status).To(Equal(status))
	Expect(cond.Reason).To(Equal(reason))
	Expect(cond.ObservedGeneration).To(Equal(h.obj.Generation))
	raw, err := json.Marshal(h.obj)
	Expect(err).NotTo(HaveOccurred())
	Expect(string(raw)).NotTo(ContainSubstring("sensitive-timeout-marker"))
	Expect(string(raw)).NotTo(ContainSubstring("synthetic"))
}

var _ = Describe("Per-machine bootstrap removal", func() {
	It("requires live NodeRef and guest completion, then verifies both channels after a timeout without reissuing", func() {
		h := identityCase()
		expectCleanup(h, vm.CleanupUnavailable, metav1.ConditionUnknown)
		stub := newCleanupFixture(h)
		h.cloud.instances[0].Running = true
		n := fixtureNode(h, "node-"+h.obj.Status.VMUUID)
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, n)).To(Succeed()) })
		stub.observed.Outcome = vm.BootstrapConsumed
		stub.observed.NodeUID = n.UID
		h.step()
		expectCleanup(h, vm.WaitingForConsumption, metav1.ConditionFalse)
		h.machine.Status.NodeRef.Name = n.Name
		Expect(k8sClient.Status().Update(ctx, h.machine)).To(Succeed())
		stub.observed.Outcome = vm.BootstrapPending
		h.step()
		expectCleanup(h, vm.WaitingForConsumption, metav1.ConditionFalse)
		Expect(stub.removals).To(BeZero())
		stub.observed.Outcome = vm.BootstrapConsumed
		stub.timeout = true
		h.step()
		expectCleanup(h, vm.CleanupFailed, metav1.ConditionFalse)
		Expect(stub.removals).To(Equal(1))
		stub.timeout = false
		restarted := *h.r
		h.r = &restarted
		h.step()
		expectCleanup(h, vm.CleanupPending, metav1.ConditionFalse)
		Expect(stub.removals).To(Equal(2))
		stub.observed.Platform = vm.CopyUnreadable
		stub.observed.Guest, stub.observed.AwaitingStopStart = vm.CopyReadable, true
		h.step()
		expectCleanup(h, vm.CleanupPending, metav1.ConditionFalse)
		Expect(stub.removals).To(Equal(2))
		stub.observed.Guest, stub.observed.AwaitingStopStart = vm.CopyUnknown, false
		h.step()
		expectCleanup(h, vm.CleanupUnverified, metav1.ConditionUnknown)
		stub.observed.Guest = vm.CopyUnreadable
		h.step()
		expectCleanup(h, vm.CleanupConfirmed, metav1.ConditionTrue)
		rv := h.obj.ResourceVersion
		h.step()
		Expect(h.obj.ResourceVersion).To(Equal(rv))
		Expect(stub.removals).To(Equal(2))
		Expect(stub.isolations).To(BeZero())
		current := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(h.secret), current)).To(Succeed())
		Expect(current.ResourceVersion).To(Equal(h.secret.ResourceVersion))
		Expect(current.Data).To(Equal(h.secret.Data))
		submits := 0
		for _, action := range h.cloud.calls {
			if action == submitEvent {
				submits++
			}
		}
		Expect(submits).To(Equal(1))
		h.cloud.instances = nil
		h.step()
		expectCleanup(h, vm.CleanupUnverified, metav1.ConditionUnknown)
	})
	It("does not act after a concurrent change to NodeRef", func() {
		h := identityCase()
		n := fixtureNode(h, "node-"+h.obj.Status.VMUUID)
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, n)).To(Succeed()) })
		h.machine.Status.NodeRef.Name = n.Name
		Expect(k8sClient.Status().Update(ctx, h.machine)).To(Succeed())
		stub := newCleanupFixture(h)
		stub.observed.Outcome = vm.BootstrapConsumed
		stub.observed.NodeUID = n.UID
		stub.duringRead = func() {
			h.machine.Status.NodeRef.Name = "another"
			Expect(k8sClient.Status().Update(ctx, h.machine)).To(Succeed())
		}
		h.step()
		Expect(stub.removals).To(BeZero())
		expectCleanup(h, vm.CleanupUnverified, metav1.ConditionUnknown)
	})
	It("fences a canceled submission before retirement without a NodeRef", func() {
		h, recycle := startDeletion(true)
		stub := newCleanupFixture(h)
		h.step()
		expectCleanup(h, vm.IsolationPending, metav1.ConditionFalse)
		Expect(stub.isolations).To(Equal(1))
		Expect(stub.removals + recycle.writes).To(BeZero())
		stub.observed.Isolated, stub.observed.DeliveryStopped = true, true
		h.step()
		expectCleanup(h, vm.CleanupPending, metav1.ConditionFalse)
		Expect(stub.removals).To(Equal(1))
		stub.observed.Platform, stub.observed.Guest = vm.CopyUnreadable, vm.CopyUnreadable
		h.step()
		expectCleanup(h, vm.IsolationPending, metav1.ConditionFalse)
		Expect(recycle.writes).To(BeZero())
		stub.observed.CredentialsInvalid = true
		h.step()
		expectCleanup(h, vm.CleanupConfirmed, metav1.ConditionTrue)
		h.step()
		expectRetirement(h, vm.RetirePending, true)
		Expect(recycle.writes).To(Equal(1))
		reads := stub.reads
		recycle.target.State = c.InRecycleBin
		h.step()
		expectRetirement(h, "Recycled", false)
		Expect(stub.reads).To(Equal(reads))
	})
	It("reads a legacy claim without granting authority over a new Secret", func() {
		h := identityCase()
		stub := newCleanupFixture(h)
		record, err := decodeRecord(h.obj)
		Expect(err).NotTo(HaveOccurred())
		record.Delivery = vm.DeliveryVersion{}
		raw, err := encodeRecord(record)
		Expect(err).NotTo(HaveOccurred())
		Expect(raw).NotTo(ContainSubstring("\"Delivery\""))
		h.obj.Annotations[infrav1.CreateJournalAnnotation] = raw
		Expect(k8sClient.Update(ctx, h.obj)).To(Succeed())
		h.step()
		expectCleanup(h, vm.CleanupUnavailable, metav1.ConditionUnknown)
		Expect(stub.reads).To(BeZero())
		record, err = decodeRecord(h.obj)
		Expect(err).NotTo(HaveOccurred())
		Expect(record.State).To(Equal(vm.Claimed))
	})
})
