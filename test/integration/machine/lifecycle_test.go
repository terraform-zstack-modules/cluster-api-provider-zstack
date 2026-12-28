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

package machine_test

import (
	"testing"

	core "k8s.io/api/core/v1"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/controller"
)

func (m *machine) submit() {
	m.t.Helper()
	must(m.t, m.api.Create(m.t.Context(), m.secret))
	row := m.step()
	r := row.Status.Operation
	if r == nil || r.ID != m.op.ID || m.counts.creates != 1 || row.Spec.ProviderID != "" {
		m.t.Fatal("missing initial submission")
	}
	switch {
	case m.lost:
		if r.Phase != "Uncertain" {
			m.t.Fatal("lost response marked known")
		}
	case m.reg.Scope.Platform == c.ZSvirt:
		if r.Phase != "Polling" || r.TaskID != m.op.ID {
			m.t.Fatal("wrong detached job")
		}
	default:
		if r.Phase != "Verifying" || r.TaskID != "" {
			m.t.Fatal("unexpected synchronous receipt")
		}
	}
	must(m.t, m.api.Delete(m.t.Context(), m.secret))
}

func (m *machine) confirm() {
	m.t.Helper()
	row := m.step()
	wantID := "zstack://" + string(m.reg.Scope.Platform) + "/" + m.op.Binding.VMUUID
	if row.Spec.ProviderID != wantID || row.Status.VMUUID != m.op.Binding.VMUUID ||
		row.Status.Operation == nil || row.Status.Operation.Phase != "Confirmed" ||
		!meta.IsStatusConditionTrue(row.Status.Conditions, capi.ReadyCondition) || m.counts.creates != 1 {
		m.t.Fatal("instance was not confirmed from its original binding")
	}
}

func (m *machine) startDeletion() {
	ctx := m.t.Context()
	owner := new(capi.Machine)
	must(m.t, m.api.Get(ctx, m.key, owner))
	must(m.t, m.api.Delete(ctx, m.current()))
	before := m.counts
	m.expectHeld()
	if m.counts != before {
		m.t.Fatal("provider acted before CAPI deletion")
	}
	must(m.t, m.api.Delete(ctx, owner))
	must(m.t, m.api.Get(ctx, m.key, owner))
	meta.SetStatusCondition(&owner.Status.Conditions, metav1.Condition{Type: capi.MachineDeletingCondition,
		Status: metav1.ConditionTrue, ObservedGeneration: owner.Generation,
		Reason: capi.MachineDeletingWaitingForInfrastructureDeletionReason})
	must(m.t, m.api.Status().Update(ctx, owner))
}

const retirement = "RetirementComplete"

func (m *machine) expectHeld() {
	m.t.Helper()
	obj := m.step()
	if !controllerutil.ContainsFinalizer(obj, infra.MachineFinalizer) ||
		meta.IsStatusConditionTrue(obj.Status.Conditions, retirement) {
		m.t.Fatal("released without retirement proof")
	}
}

func (m *machine) finish() {
	m.t.Helper()
	obj := m.step()
	if controllerutil.ContainsFinalizer(obj, infra.MachineFinalizer) ||
		!meta.IsStatusConditionTrue(obj.Status.Conditions, retirement) {
		m.t.Fatal("retirement not confirmed")
	}
}

func (m *machine) recycle() {
	m.t.Helper()
	m.expectHeld()
	if m.counts.destroys != 1 || m.current().Annotations[infra.RetireClaimAnnotation] == "" {
		m.t.Fatal("expected one claimed destroy")
	}
	if m.lost {
		m.loseStatus()
		m.lab.restart()
	} else if m.reg.Scope.Platform == c.ZSvirt {
		r := m.current().Status.Operation
		if r == nil || r.Type != "Retire" || r.TaskID == "" || r.TaskID == m.op.ID {
			m.t.Fatal("missing independent destroy job")
		}
	}
	m.expectHeld()
	id := m.op.Binding.VMUUID
	row := m.resources[id]
	delete(m.resources, id)
	m.expectHeld()
	row.State = c.InRecycleBin
	wrong := row
	wrong.RootVolumeUUID = "replacement-disk"
	m.resources[id] = wrong
	m.expectHeld()
	m.resources[id] = row
	m.finish()
	if m.counts.destroys != 1 || m.counts.creates != 1 || len(m.resources) != 2 {
		m.t.Fatal("unexpected resource or write count")
	}
	for key, item := range m.resources {
		if key != id && (item.State != c.Present || item.RootVolumeUUID != "keep") {
			m.t.Fatal("foreign VM modified")
		}
	}
}

func TestConformance(t *testing.T) {
	api := managementAPI(t)
	for _, pair := range [][2]c.Platform{{c.Cloud, c.ZSvirt}, {c.Cloud, c.Cloud}, {c.ZSvirt, c.ZSvirt}} {
		t.Run("lifecycle/"+string(pair[0])+"-"+string(pair[1]), func(t *testing.T) {
			a, b := newLab(t, api, pair[0], pair[1])
			a.submit()
			b.submit()
			for _, m := range []*machine{a, b} {
				m.confirm()
				m.linkNode()
				m.rotate()
				m.startDeletion()
				m.recycle()
				if (m.reg.Scope.Platform == c.ZSvirt) != (m.counts.polls > 0) {
					t.Fatal("wrong job capability")
				}
			}
		})
	}
	t.Run("lost receipts and restart", func(t *testing.T) {
		a, b := newLab(t, api, c.Cloud, c.ZSvirt)
		for _, m := range []*machine{a, b} {
			m.lost = true
			m.submit()
			m.loseStatus()
			m.lab.restart()
			m.conflict = true
			blocked := m.step()
			if blocked.Spec.ProviderID != "" || m.counts.creates != 1 {
				t.Fatal("adopted ambiguous ownership")
			}
			m.conflict = false
			m.confirm()
			m.startDeletion()
			m.denied = true
			m.expectHeld()
			if m.counts.destroys != 0 || m.counts.inspections != 0 {
				t.Fatal("retirement continued after revocation")
			}
			m.denied = false
			m.conflict = true
			m.expectHeld()
			if m.counts.destroys != 0 || m.counts.inspections == 0 {
				t.Fatal("unsafe ownership check")
			}
			m.conflict = false
			m.recycle()
		}
	})
	t.Run("cancel before submission", func(t *testing.T) {
		a, b := newLab(t, api, c.Cloud, c.ZSvirt)
		for _, m := range []*machine{a, b} {
			before := m.counts
			m.startDeletion()
			m.finish()
			if m.counts != before || len(m.resources) != 1 {
				t.Fatal("platform call for an unsubmitted machine")
			}
		}
	})
	t.Run("cancel in flight", func(t *testing.T) {
		a, b := newLab(t, api, c.Cloud, c.ZSvirt)
		for _, m := range []*machine{a, b} {
			m.lost = m.reg.Scope.Platform == c.Cloud
			m.submit()
			m.startDeletion()
			if m.reg.Scope.Platform == c.ZSvirt {
				m.processing = true
				m.expectHeld()
				if m.counts.polls == 0 || m.counts.inspections != 0 {
					t.Fatal("did not await known create job")
				}
				m.processing = false
				m.expired = true
			}
			id := m.op.Binding.VMUUID
			row := m.resources[id]
			delete(m.resources, id)
			m.expectHeld()
			if m.counts.destroys != 0 || m.counts.inspections == 0 {
				t.Fatal("missing VM treated as settled")
			}
			m.resources[id] = row
			m.recycle()
		}
	})
}

func (m *machine) loseStatus() {
	row := m.current()
	row.Status = infra.ZStackMachineStatus{}
	must(m.t, m.api.Status().Update(m.t.Context(), row))
}

func (m *machine) rotate() {
	ctx := m.t.Context()
	before := m.counts
	cred := new(core.Secret)
	must(m.t, m.api.Get(ctx, m.reg.Credential, cred))
	m.generation = "rotated"
	cred.Data["credentials"] = []byte(m.credential())
	must(m.t, m.api.Update(ctx, cred))
	m.expired = true
	m.confirm()
	if m.counts.lookups != before.lookups+1 ||
		m.reg.Scope.Platform == c.ZSvirt && m.counts.polls != before.polls+1 {
		m.t.Fatal("rotation did not recover the original VM after the job expired")
	}
	if m.counts.revokes != before.revokes+1 || m.counts.opens != before.opens+1 {
		m.t.Fatal("rotation did not replace exactly the affected session")
	}
	// Same Secret name and project with a different connection cannot move the binding.
	before = m.counts
	original := m.reg.Scope
	m.reg.Scope.ConnectionID = "replacement"
	m.step()
	m.reg.Scope = original
	if m.counts != before {
		m.t.Fatal("contacted a replacement backend for an existing VM")
	}
}

func (m *machine) linkNode() {
	ctx := m.t.Context()
	owner := new(capi.Machine)
	must(m.t, m.api.Get(ctx, m.key, owner))
	owner.Spec.ProviderID = m.current().Spec.ProviderID
	must(m.t, m.api.Update(ctx, owner))
	owner.Status.NodeRef.Name = "node-" + m.op.Binding.VMUUID
	must(m.t, m.api.Status().Update(ctx, owner))
	m.node = &core.Node{ObjectMeta: metav1.ObjectMeta{Name: owner.Status.NodeRef.Name, UID: owner.UID + "-node",
		Annotations: map[string]string{capi.ClusterNameAnnotation: owner.Spec.ClusterName,
			capi.ClusterNamespaceAnnotation: owner.Namespace, capi.MachineAnnotation: owner.Name}},
		Spec:   core.NodeSpec{ProviderID: owner.Spec.ProviderID},
		Status: core.NodeStatus{Addresses: []core.NodeAddress{{Type: core.NodeInternalIP, Address: nodeIP}}}}
	row := m.step()
	if row.Annotations[infra.NodeUIDAnnotation] != string(m.node.UID) ||
		!meta.IsStatusConditionTrue(row.Status.Conditions, controller.NodeIdentityVerified) {
		m.t.Fatal("provider ID and NodeRef did not resolve to one pinned Node")
	}
}
