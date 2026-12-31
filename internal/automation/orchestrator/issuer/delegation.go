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

package issuer

import (
	"context"
	"time"

	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	g "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/hostverify"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/guest/policy"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

func (q *publication) delegations(ctx context.Context, machines []infra.ZStackMachine, rows []g.Evidence) []g.Permit {
	var out []g.Permit
	for _, e := range rows {
		op := e.Create
		if e.Site != q.config.Site || e.RequestUID != string(q.binding.RequestUID) || e.InfrastructureUID != string(q.binding.InfrastructureUID) ||
			e.NetworkID != q.config.NetworkID || e.ImageID != q.config.ImageID || op.Binding.ClusterUID != string(q.binding.ClusterUID) ||
			op.Check(q.config.Site.Scope, c.Create) != c.NoFailure {
			continue
		}
		t := g.Target{RequestUID: e.RequestUID, InfrastructureUID: e.InfrastructureUID, Create: op, OperationID: op.ID, Action: g.ReadOriginal, ReadOf: g.CreateVM}
		if !hostverify.Completed(op, c.NewReceipt(e.Outcome, e.TaskID, c.NoFailure)) {
			if q.cancel && !q.historical && (e.Outcome == c.Accepted || e.Outcome == c.Unknown) {
				if op.Binding.Scope.Platform == c.ZSvirt {
					if e.TaskID != op.ID {
						continue
					}
					t.TaskID = op.ID
				}
				out = append(out, q.permit(g.Command{Target: t}))
			}
			continue
		}
		if q.historical {
			out = append(out, q.recover(t, e, false)...)
			continue
		}
		deleting := q.deleting(ctx, machines, op)
		held := q.held(ctx, machines, e)
		if q.cancel || deleting || held {
			out = append(out, q.permit(g.Command{Target: t}))
			if e.TaskID != "" && op.Binding.Scope.Platform == c.ZSvirt {
				t.TaskID = e.TaskID
				out = append(out, q.permit(g.Command{Target: t}))
				t.TaskID = ""
			}
		}
		out = append(out, q.maintenance(ctx, t, e, deleting || held)...)
		out = append(out, q.retirement(ctx, t, e, deleting)...)
	}
	return out
}

func (q *publication) deleting(ctx context.Context, machines []infra.ZStackMachine, op c.Operation) bool {
	for i := range machines {
		z := &machines[i]
		ref := meta.GetControllerOf(z)
		if ref == nil || string(ref.UID) != op.Binding.MachineUID || z.DeletionTimestamp == nil {
			continue
		}
		var m capi.Machine
		if q.store.Reader.Get(ctx, client.ObjectKey{Namespace: z.Namespace, Name: ref.Name}, &m) != nil || m.DeletionTimestamp == nil || m.UID != ref.UID {
			return false
		}
		if _, cp := m.Labels[capi.MachineControlPlaneLabel]; cp && (!q.cancel || q.owner.DeletionTimestamp == nil) {
			return false
		}
		bound, err := q.store.CheckMachine(ctx, &q.owner, &q.cluster, &m, z)
		if err != nil || q.store.AuthorizeRetirement(bound, op.Binding) != c.Allowed {
			return false
		}
		store := identity.BindingStore{Reader: q.store.Reader, Authorize: q.store.Authorize}
		current, e := store.Read(bound, identity.BindingTarget{Key: client.ObjectKeyFromObject(z), InfrastructureUID: z.UID, MachineUID: m.UID, ClusterUID: q.owner.UID, Scope: op.Binding.Scope})
		r, err := vm.ReadCreateRecord(z)
		return e == nil && err == nil && r.State == vm.Claimed && r.Intent.Operation == op && op == current && r.Parameters == z.Spec.MachineParameters
	}
	return false
}

// A cancellation write must also fit the independent guest window.
// Read-only retirement remains available to verify the original result.
func (q *publication) retirement(ctx context.Context, t g.Target, e g.Evidence, deleting bool) []g.Permit {
	if !deleting || e.Retirement != nil {
		return q.recover(t, e, false)
	}
	cfg := q.config
	w, err := (policy.Subject{Owner: cfg.Owner, Binding: cfg.Binding}).ReadWindow(ctx, q.store.Reader, client.ObjectKey{Namespace: cfg.SystemNamespace, Name: policy.EvidenceName}, cfg.GuestUID, q.binding, t.Create)
	if err != nil || !w.AllowCancel || w.ApprovalID == q.record.ApprovalID || time.Now().Before(w.Opens) || !time.Now().Before(w.Closes) {
		return q.recover(t, e, false)
	}
	items := q.recover(t, e, true)
	for i := range items {
		if items[i].Target.Action == g.RetireVM {
			items[i].ApprovalID = w.ApprovalID
			for _, end := range []time.Time{w.Closes, w.ValidUntil} {
				if end.Before(items[i].ValidUntil) {
					items[i].ValidUntil = end
				}
			}
		}
	}
	return items
}

func (q *publication) recover(t g.Target, e g.Evidence, deleting bool) []g.Permit {
	v := q.grant.Retirement
	if !q.config.AllowRetire || v.Mode != "Delay" || !v.DedicatedRoot || !v.RetentionVerified || !v.NoManagedBackends || e.RootUUID == "" || e.RootUUID == t.Create.Binding.VMUUID {
		return nil
	}
	t.ReadOf, t.OperationID, t.RootUUID = g.RetireVM, vm.RetireOperation(t.Create).ID, e.RootUUID
	out := []g.Permit{q.permit(g.Command{Target: t})}
	if !q.historical && deleting && (e.Recycle == nil || e.Recycle.State == c.Present) {
		t.Action, t.ReadOf = g.RetireVM, ""
		out = append(out, q.permit(g.Command{Target: t}))
	}
	return out
}

func (q *publication) maintenance(ctx context.Context, t g.Target, e g.Evidence, deleting bool) []g.Permit {
	cfg := q.config
	w, err := (policy.Subject{Owner: cfg.Owner, Binding: cfg.Binding}).ReadWindow(ctx, q.store.Reader, client.ObjectKey{Namespace: cfg.SystemNamespace, Name: policy.EvidenceName}, cfg.GuestUID, q.binding, t.Create)
	if err != nil || e.TagUUID == "" || w.ApprovalID == q.record.ApprovalID {
		return nil
	}
	if (deleting || q.cancel) && !w.AllowCancel {
		w.AllowRemove = false
	}
	var p infra.ZStackResourcePolicy
	if q.store.Reader.Get(ctx, client.ObjectKey{Name: cfg.ResourcePolicy}, &p) != nil || p.Generation != cfg.Binding.PolicyGeneration || string(p.UID) != cfg.Binding.PolicyUID || p.DeletionTimestamp != nil || !p.Spec.Enabled {
		return nil
	}
	return q.window(w, t, e.TagUUID, p.Spec.AllowStopStart && !deleting && !q.cancel)
}

func (q *publication) window(w policy.Window, t g.Target, tag string, power bool) []g.Permit {
	var out []g.Permit
	now := time.Now()
	active := !now.Before(w.Opens) && now.Before(w.Closes) && now.Before(w.ValidUntil)
	for _, operation := range []struct {
		a       g.Action
		id, tag string
		write   bool
	}{
		{g.RemoveTag, w.RemoveID, tag, w.AllowRemove},
		{g.StopVM, w.StopID, "", power && w.AllowStopStart && w.LoadProtected},
		{g.StartVM, w.StartID, "", power && w.AllowStopStart && w.LoadProtected},
	} {
		t.Action, t.ReadOf, t.OperationID, t.TagUUID = g.ReadOriginal, operation.a, operation.id, operation.tag
		permit := q.permit(g.Command{Target: t})
		permit.ApprovalID = w.ApprovalID
		if w.ValidUntil.Before(permit.ValidUntil) {
			permit.ValidUntil = w.ValidUntil
		}
		out = append(out, permit)
		if !active || !operation.write {
			continue
		}
		t.Action, t.ReadOf = operation.a, ""
		permit.Target = t
		permit.PayloadSHA256 = (g.Command{Target: t}).Digest()
		if w.Closes.Before(permit.ValidUntil) {
			permit.ValidUntil = w.Closes
		}
		out = append(out, permit)
	}
	return out
}

func (q *publication) held(ctx context.Context, machines []infra.ZStackMachine, e g.Evidence) bool {
	if e.PoolUID == "" || e.PoolUID != string(q.record.Objects["MachineDeployment/"+q.owner.Name+"-workers"]) {
		return false
	}
	for i := range machines {
		z := &machines[i]
		if string(z.UID) != e.MachineInfrastructureUID || z.DeletionTimestamp != nil {
			continue
		}
		ref := meta.GetControllerOf(z)
		if ref == nil || string(ref.UID) != e.Create.Binding.MachineUID || ref.Kind != machineKind {
			return false
		}
		var m capi.Machine
		if q.store.Reader.Get(ctx, client.ObjectKey{Namespace: z.Namespace, Name: ref.Name}, &m) != nil || m.UID != ref.UID || !identity.RetiringWorker(&m) {
			return false
		}
		pool, ok := q.lineage(ctx, &m)
		return ok && pool == e.PoolUID
	}
	return false
}
