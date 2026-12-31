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
	"net/http"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

type recycleSession struct {
	*clusterSession
	target        c.RecycleTarget
	failure       c.Reason
	reads, writes int
	beforeClaim   func()
}

func (s *recycleSession) InspectRetirement(_ context.Context, b c.Binding) (c.RecycleTarget, c.Reason) {
	s.reads++
	Expect(b).To(Equal(s.target.Binding))
	return s.target, s.failure
}

func (s *recycleSession) RetireVM(ctx context.Context, op c.Operation) c.Receipt {
	if s.beforeClaim != nil {
		s.beforeClaim()
	}
	if vm.ClaimRetirement(ctx, op) != c.Allowed {
		return c.NewReceipt(c.Rejected, "", c.PermissionDenied)
	}
	s.writes++
	return c.NewReceipt(c.Accepted, "retire-job", c.NoFailure)
}

func startDeletion(submitted bool) (*machineCase, *recycleSession) {
	GinkgoHelper()
	if submitted {
		return startDeletionWithState(vm.Claimed)
	}
	return startDeletionWithState(vm.Prepared)
}

func startDeletionWithState(state vm.CreateState) (*machineCase, *recycleSession) {
	GinkgoHelper()
	var cleanup []client.Object
	// Run after normal helpers have checked their resources. A second
	// finalizer keeps each deleting object observable through those checks.
	DeferCleanup(func() {
		for _, obj := range cleanup {
			if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj); err == nil {
				obj.SetFinalizers(nil)
				Expect(k8sClient.Update(ctx, obj)).To(Succeed())
			}
		}
	})
	h := newMachineCase()
	h.attach()
	h.run()
	if state == vm.Rejected {
		h.cloud.reply = c.NewReceipt(c.Rejected, "", c.PermissionDenied)
	}
	if state != vm.Prepared {
		persist(h.secret)
	}
	h.step()
	h.cloud.before(state)
	s := &recycleSession{clusterSession: h.session, target: c.RecycleTarget{Binding: h.cloud.operation.Binding, RootVolumeUUID: "root-a", ImageID: h.obj.Spec.ImageID, State: c.Present}}
	var err error
	h.r.Sessions, err = identity.NewPool(k8sClient, h.r.Authorize, func(context.Context, identity.Registration, *http.Client, identity.Credentials) (identity.Session, error) {
		return s, nil
	}, 10*time.Second)
	Expect(err).NotTo(HaveOccurred())
	h.r.AuthorizeRetirement = func(_ context.Context, b c.Binding) c.Decision {
		Expect(b).To(Equal(h.cloud.operation.Binding))
		return c.Allowed
	}
	// The first-host reservation and workload API are intentionally gone.
	h.r.Resolve = nil
	cleanup = []client.Object{h.obj, h.machine, h.owner, h.infra}
	for _, obj := range cleanup {
		controllerutil.AddFinalizer(obj, otherFinalizer)
		Expect(k8sClient.Update(ctx, obj)).To(Succeed())
	}
	Expect(k8sClient.Delete(ctx, h.obj)).To(Succeed())
	h.step()
	expectRetirement(h, waitingForCAPI, true)
	Expect(s.reads).To(BeZero())
	Expect(k8sClient.Delete(ctx, h.machine)).To(Succeed())
	Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(h.machine), h.machine)).To(Succeed())
	h.step()
	expectRetirement(h, waitingForCAPI, true)
	meta.SetStatusCondition(&h.machine.Status.Conditions, metav1.Condition{Type: clusterv1.MachineDeletingCondition, Status: metav1.ConditionTrue, ObservedGeneration: h.machine.Generation, Reason: clusterv1.MachineDeletingWaitingForInfrastructureDeletionReason})
	Expect(k8sClient.Status().Update(ctx, h.machine)).To(Succeed())
	return h, s
}

func expectRetirement(h *machineCase, reason string, held bool) {
	GinkgoHelper()
	cond := meta.FindStatusCondition(h.obj.Status.Conditions, retirementCondition)
	Expect(cond).NotTo(BeNil())
	Expect(cond.Reason).To(Equal(reason))
	want := metav1.ConditionTrue
	if held {
		want = metav1.ConditionFalse
	}
	Expect(cond.Status).To(Equal(want))
	Expect(h.obj.Finalizers).To(ContainElement(otherFinalizer))
	Expect(controllerutil.ContainsFinalizer(h.obj, infrav1.MachineFinalizer)).To(Equal(held))
}

var _ = Describe("Machine retirement", func() {
	It("cancels a durable pre-submission intent without a cloud session", func() {
		h, s := startDeletion(false)
		h.r.AuthorizeRetirement = nil
		h.step()
		expectRetirement(h, canceledCreate, false)
		Expect(s.reads + s.writes).To(BeZero())
	})
	It("releases a persisted rejection after CAPI handoff without a retirement write", func() {
		h, s := startDeletionWithState(vm.Rejected)
		h.r.AuthorizeRetirement = nil
		h.step()
		expectRetirement(h, canceledCreate, false)
		Expect(s.reads + s.writes).To(BeZero())
	})
	It("holds a late create, claims once, then verifies the original root after restart during cluster teardown", func() {
		h, s := startDeletion(true)
		Expect(k8sClient.Delete(ctx, h.infra)).To(Succeed())
		Expect(k8sClient.Delete(ctx, h.owner)).To(Succeed())
		s.failure = c.NotFound
		h.step()
		expectRetirement(h, "WaitingForCreateEvidence", true)
		s.failure = c.NoFailure
		authorize := h.r.AuthorizeRetirement
		h.r.AuthorizeRetirement = nil
		h.step()
		expectRetirement(h, vm.RetireDenied, true)
		Expect(s.writes).To(BeZero())
		h.r.AuthorizeRetirement = authorize
		h.step()
		expectRetirement(h, vm.RetirePending, true)
		Expect(h.obj.Status.Operation.TaskID).To(Equal("retire-job"))
		Expect(h.obj.Annotations).To(HaveKey(infrav1.RetireClaimAnnotation))
		Expect(s.writes).To(Equal(1))
		h.obj.Status = infrav1.ZStackMachineStatus{}
		Expect(k8sClient.Status().Update(ctx, h.obj)).To(Succeed())
		h.step()
		expectRetirement(h, vm.RetirePending, true)
		s.failure = c.NotFound
		h.step()
		expectRetirement(h, vm.RetirePending, true)
		s.failure = c.NoFailure
		s.target.State = c.InRecycleBin
		original := s.target.RootVolumeUUID
		s.target.RootVolumeUUID = "wrong-root"
		h.step()
		expectRetirement(h, vm.RetireConflict, true)
		s.target.RootVolumeUUID = original
		h.step()
		expectRetirement(h, "Recycled", false)
		h.step()
		Expect(s.writes).To(Equal(1))
		Expect(h.cloud.calls).To(Equal([]string{loginEvent, lookupEvent, submitEvent}))
	})
	It("rejects a second claimant in this cluster but not a namesake elsewhere", func() {
		h, s := startDeletion(true)
		other := attachedMachine(h.clusterCase)
		other.Spec.ProviderID = identity.ProviderID(h.cloud.operation.Binding)
		Expect(k8sClient.Update(ctx, other)).To(Succeed())
		h.step()
		expectRetirement(h, vm.RetireConflict, true)
		Expect(s.reads).To(BeZero())
		other.Spec.ClusterName = "separate-cluster"
		Expect(k8sClient.Update(ctx, other)).To(Succeed())
		h.step()
		Expect(s.writes).To(Equal(1))
	})
	It("allows a single CAS winner, then only reads after a crash before dispatch", func() {
		h, s := startDeletion(true)
		h.r.AuthorizeRetirement = func(context.Context, c.Binding) c.Decision { return c.Allowed }
		p, err := h.r.parents(ctx, h.obj)
		Expect(err).NotTo(HaveOccurred())
		plan, err := h.r.deletionPlan(ctx, h.obj, p)
		Expect(err).NotTo(HaveOccurred())
		claim := vm.RetireClaim{Operation: vm.RetireOperation(plan.create.Intent.Operation), RootVolumeUUID: s.target.RootVolumeUUID}
		results := make(chan c.Decision, 2)
		for range 2 {
			go func() { defer GinkgoRecover(); results <- h.r.claimRetirement(ctx, plan, claim) }()
		}
		Expect([]c.Decision{<-results, <-results}).To(ConsistOf(c.Allowed, c.Unverified))
		h.step()
		expectRetirement(h, vm.RetirePending, true)
		Expect(s.writes).To(BeZero())
	})
	It("rejects ownership conflicts, stale writes and revoked grants at dispatch", func() {
		h, s := startDeletion(true)
		s.failure = c.Conflict
		h.step()
		expectRetirement(h, vm.RetireConflict, true)
		s.failure = c.NoFailure
		s.beforeClaim = func() {
			h.reload()
			h.obj.Labels = map[string]string{"test": "changed"}
			Expect(k8sClient.Update(ctx, h.obj)).To(Succeed())
		}
		h.step()
		expectRetirement(h, vm.RetireDenied, true)
		s.beforeClaim = func() { h.registration.VersionVerified = false }
		h.step()
		expectRetirement(h, vm.RetireDenied, true)
		Expect(h.obj.Annotations).NotTo(HaveKey(infrav1.RetireClaimAnnotation))
		Expect(s.writes).To(BeZero())
		h.registration.VersionVerified = true
		s.beforeClaim = nil
		h.step()
		Expect(s.writes).To(Equal(1))
	})
})
