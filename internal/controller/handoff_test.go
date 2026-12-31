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

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

var _ = Describe("Unattended retirement handoff", func() {
	It("acquires one retirement turn before handoff and before the session", func() {
		h, s := startDeletion(true)
		original := h.r.CheckMachine
		busy := true
		owned := false
		turns := 0
		checks := 0
		h.r.CheckMachine = func(ctx context.Context, c *clusterv1.Cluster, z *infrav1.ZStackCluster, m *clusterv1.Machine, obj *infrav1.ZStackMachine) (context.Context, error) {
			scoped, err := original(ctx, c, z, m, obj)
			if err != nil {
				return nil, err
			}
			scoped = registration.WithCleanupCheck(scoped, func(context.Context, registration.CleanupFiles) bool { return false })
			return (registration.Store{}).WithCleanupTurn(scoped, func(ctx context.Context, work func(context.Context) (string, error)) (string, error) {
				turns++
				if busy {
					return "", registration.ErrCleanupBusy
				}
				Expect(owned).To(BeFalse())
				owned = true
				defer func() { owned = false }()
				return work(ctx)
			}), nil
		}
		h.r.ConfirmHandoff = func(context.Context, *infrav1.ZStackMachine, vm.CreateRecord) bool {
			checks++
			Expect(owned).To(BeTrue())
			return true
		}
		h.r.RecheckHandoff = func(context.Context, *infrav1.ZStackMachine, vm.CreateRecord, string) bool { return owned }
		s.beforeClaim = func() { Expect(owned).To(BeTrue()) }
		Expect(h.step()).To(BeNumerically(">", 0))
		Expect(checks + s.reads + s.writes).To(BeZero())
		Expect(h.obj.Annotations).NotTo(HaveKey(infrav1.RetireClaimAnnotation))
		busy = false
		h.step()
		Expect(owned).To(BeFalse())
		Expect(s.writes).To(Equal(1))
		Expect(turns).To(Equal(2))
		reads := s.reads
		h.step()
		Expect(turns).To(Equal(3))
		Expect(s.reads).To(BeNumerically(">", reads))
		Expect(s.writes).To(Equal(1))
		Expect(checks).To(Equal(1))
	})
	It("requires current evidence before the sole claim and only observes an existing claim", func() {
		h, s := startDeletion(true)
		valid := false
		checks := 0
		rechecks := 0
		h.r.RecheckHandoff = func(_ context.Context, z *infrav1.ZStackMachine, create vm.CreateRecord, root string) bool {
			rechecks++
			return valid && root == s.target.RootVolumeUUID && z.UID == h.obj.UID && create.Intent.Operation.Binding == s.target.Binding
		}
		h.r.ConfirmHandoff = func(_ context.Context, z *infrav1.ZStackMachine, create vm.CreateRecord) bool {
			checks++
			Expect(z.UID).To(Equal(h.obj.UID))
			Expect(z.DeletionTimestamp).NotTo(BeNil())
			Expect(create.Intent.Operation.Binding).To(Equal(s.target.Binding))
			return valid
		}
		h.step()
		Expect(checks).To(Equal(1))
		Expect(s.reads + s.writes).To(BeZero())
		valid = true
		h.step()
		Expect(s.writes).To(Equal(1))
		Expect(checks).To(Equal(2))
		valid = false
		h.step()
		Expect(checks).To(Equal(2))
		Expect(rechecks).To(Equal(1))
		Expect(s.writes).To(Equal(1))
	})
	It("refuses to claim when the handoff is revoked during platform inspection", func() {
		h, s := startDeletion(true)
		active := true
		h.r.ConfirmHandoff = func(context.Context, *infrav1.ZStackMachine, vm.CreateRecord) bool { return active }
		h.r.RecheckHandoff = func(context.Context, *infrav1.ZStackMachine, vm.CreateRecord, string) bool { return active }
		s.beforeClaim = func() { active = false }
		h.step()
		Expect(active).To(BeFalse())
		Expect(s.writes).To(BeZero())
		Expect(h.obj.Annotations).NotTo(HaveKey(infrav1.RetireClaimAnnotation))
	})
	It("rejects a new revision while validating the handoff", func() {
		h, s := startDeletion(true)
		called := false
		h.r.RecheckHandoff = func(context.Context, *infrav1.ZStackMachine, vm.CreateRecord, string) bool { return true }
		h.r.ConfirmHandoff = func(_ context.Context, z *infrav1.ZStackMachine, _ vm.CreateRecord) bool {
			called = true
			z.Annotations["test.local/changed"] = "yes"
			Expect(k8sClient.Update(ctx, z)).To(Succeed())
			return true
		}
		h.step()
		Expect(called).To(BeTrue())
		Expect(s.reads + s.writes).To(BeZero())
		Expect(h.obj.Annotations).NotTo(HaveKey(infrav1.RetireClaimAnnotation))
	})
})
