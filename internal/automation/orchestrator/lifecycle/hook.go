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

package lifecycle

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	g "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	nv "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/nodeverify"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/pool"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/registration"
	r "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/retirement"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
)

func hook(ctx context.Context, api client.Client, m *capi.Machine, add bool) error {
	if m == nil || m.UID == "" || m.ResourceVersion == "" || add && m.DeletionTimestamp != nil {
		return r.ErrDenied
	}
	if _, cp := m.Labels[capi.MachineControlPlaneLabel]; cp {
		return r.ErrDenied
	}
	type patch struct {
		Op    string `json:"op"`
		Path  string `json:"path"`
		Value any    `json:"value,omitempty"`
	}
	const check = "test"
	key := identity.RetirementHook
	value, present := m.Annotations[key]
	if present && value != string(m.UID) {
		return r.ErrDenied
	}
	if present == add {
		return nil
	}
	ops := []patch{{check, "/metadata/uid", m.UID}, {check, "/metadata/resourceVersion", m.ResourceVersion}}
	path := "/metadata/annotations/" + strings.ReplaceAll(key, "/", "~1")
	if add {
		if len(m.Annotations) == 0 {
			ops = append(ops, patch{"add", "/metadata/annotations", map[string]string{}})
		}
		ops = append(ops, patch{"add", path, string(m.UID)})
	} else {
		ops = append(ops, patch{check, path, value}, patch{"remove", path, nil})
	}
	raw, err := json.Marshal(ops)
	if err != nil || api.Patch(ctx, m.DeepCopy(), client.RawPatch(types.JSONPatchType, raw)) != nil {
		return r.ErrUnknown
	}
	return nil
}

func (a Controller) install(ctx context.Context, q pool.Query, rows []original) error {
	for _, o := range rows {
		if o.machine == nil || o.PoolUID == "" {
			continue
		}
		if !o.active(q.PoolUID) || !slices.Contains(o.machine.Finalizers, capi.MachineFinalizer) {
			return r.ErrDenied
		}
		if _, err := a.window(ctx, lease.Binding{RequestUID: q.Target.UID, ClusterUID: q.ClusterUID, InfrastructureUID: q.InfrastructureUID}, o.Create); err != nil {
			return err
		}
		if err := hook(ctx, a.API, o.machine, true); err != nil {
			return err
		}
	}
	return nil
}

func awaiting(m *capi.Machine) bool {
	if !identity.RetiringWorker(m) {
		return false
	}
	cond := meta.FindStatusCondition(m.Status.Conditions, capi.MachineDeletingCondition)
	_, skip := m.Annotations[capi.ExcludeNodeDrainingAnnotation]
	deadline := m.Spec.Deletion.NodeDrainTimeoutSeconds
	return !skip && (deadline == nil || *deadline == 0) && cond != nil && cond.Status == metav1.ConditionTrue && cond.Reason == capi.MachineDeletingWaitingForPreTerminateHookReason
}

func (a Controller) selected(ctx context.Context, p *approval.Plan, l lease.Lease, h reg.History, o original, md *capi.MachineDeployment) bool {
	m := o.machine
	if p == nil || m == nil || o.z == nil || o.PoolUID == "" || md.UID != types.UID(o.PoolUID) || md.Spec.Replicas == nil || *md.Spec.Replicas != p.Request.Workers.Replicas || md.DeletionTimestamp != nil || m.DeletionTimestamp == nil || m.UID != o.member().MachineUID || m.Spec.ClusterName != p.Target.Key.Name || o.z.UID != types.UID(o.MachineInfrastructureUID) || !metav1.IsControlledBy(o.z, m) {
		return false
	}
	q := pool.Query{Subject: pool.Subject{Target: h.Target, Scope: a.Site.Scope, ClusterUID: l.ClusterUID, InfrastructureUID: l.InfrastructureUID, PoolUID: md.UID}, Generation: p.Generation, ResourceVersion: md.ResourceVersion}
	return pool.PendingShrink(ctx, a.API, a.Policy.Namespace, a.ResizeUID, q, *md.Spec.Replicas, o.member())
}

// Shrink runs before an ordinary reconcile. Never choose a victim or skip
// upstream eviction. Only CAPI's post-drain pre-terminate condition qualifies.
func (a Controller) Shrink(ctx context.Context, p *approval.Plan, l lease.Lease, h reg.History) (bool, error) {
	if p == nil || p.Target != h.Target || l.RequestUID != h.Target.UID || l.ClusterUID != h.ClusterUID || l.InfrastructureUID != h.InfrastructureUID {
		return false, r.ErrDenied
	}
	var all capi.MachineList
	if a.API.List(ctx, &all, client.InNamespace(l.Namespace)) != nil || all.Continue != "" {
		return false, r.ErrDenied
	}
	present := slices.ContainsFunc(all.Items, func(m capi.Machine) bool {
		return m.Spec.ClusterName == l.Name && m.Annotations[identity.RetirementHook] != ""
	})
	if !present {
		return false, nil
	}
	var md capi.MachineDeployment
	if a.API.Get(ctx, client.ObjectKey{Namespace: l.Namespace, Name: l.Name + "-workers"}, &md) != nil || md.UID != h.Objects["MachineDeployment/"+l.Name+"-workers"] || md.Spec.Replicas == nil || md.DeletionTimestamp != nil {
		return false, r.ErrDenied
	}
	rows, err := a.originals(ctx, l.Binding, h, nil)
	if err != nil {
		return false, err
	}
	remaining := 0
	for _, o := range rows {
		if o.PoolUID == "" || o.machine == nil {
			continue
		}
		remaining++
		if o.machine.DeletionTimestamp != nil && o.machine.Annotations[identity.RetirementHook] != "" {
			if !awaiting(o.machine) || !a.selected(ctx, p, l, h, o, &md) {
				return true, nil
			}
			return true, a.releaseWorker(ctx, l, h, o)
		}
	}
	if int64(remaining) == int64(*md.Spec.Replicas) && *md.Spec.Replicas <= p.Request.Workers.Replicas {
		return false, a.releaseUnused(ctx, rows)
	}
	return false, nil
}

func (a Controller) releaseUnused(ctx context.Context, rows []original) error {
	for _, o := range rows {
		if o.PoolUID != "" && o.machine != nil && o.machine.DeletionTimestamp == nil {
			if err := hook(ctx, a.API, o.machine, false); err != nil {
				return err
			}
		}
	}
	return nil
}
func (a Controller) releaseWorker(ctx context.Context, l lease.Lease, h reg.History, o original) error {
	if o.z.DeletionTimestamp != nil || !awaiting(o.machine) {
		return r.ErrDenied
	}
	w, err := a.window(ctx, l.Binding, o.Create)
	if err != nil {
		return err
	}
	t, system, err := a.Guest.Target(ctx, client.ObjectKeyFromObject(o.z))
	if err != nil || system == "" || t.Subject.Delivery.Create != o.Create {
		return r.ErrDenied
	}
	f := &frame{Snapshot: r.Snapshot{Binding: l.Binding, Target: h.Target, ValidUntil: w.Closes}}
	if a.journal(ctx, f) != nil {
		return r.ErrDenied
	}
	rec := progress{Drained: true, Detached: true, Approval: w.ApprovalID, System: system, Target: t}
	if f.state.Nodes[o.Create.ID] != rec {
		f.state.Nodes[o.Create.ID] = rec
		return a.save(ctx, f)
	}
	pair, err := a.Guest.CleanupFiles(ctx, t)
	// CleanupFiles verifies the live Secret and policy using Guest.Check.
	// Historical evidence alone cannot release a live termination barrier.
	if err != nil || !r.HandoffReady(pair, w.Closes) {
		return a.Guest.Publish(ctx, t)
	}
	if !archived(*pair, o, rec, &r.Machine{}) {
		return r.ErrDenied
	}
	if err := a.seal(ctx, f, []proof{{o: o, pair: pair, scale: true}}); err != nil {
		return err
	}
	if !r.HandoffReady(pair, w.Closes) || ctx.Err() != nil {
		return r.ErrDenied
	}
	return hook(ctx, a.API, o.machine, false)
}

func (a Controller) scaleEvidence(ctx context.Context, p *approval.Plan, l lease.Lease, h reg.History, e g.Evidence, t nv.Target) (bool, bool, error) {
	f := &frame{scale: p, Snapshot: r.Snapshot{Binding: l.Binding, Target: h.Target}}
	w, err := a.window(ctx, l.Binding, e.Create)
	if err != nil || a.journal(ctx, f) != nil {
		return false, false, r.ErrDenied
	}
	rec := f.state.Nodes[e.Create.ID]
	if !rec.Drained || !rec.Detached || rec.Approval != w.ApprovalID || rec.Target != t {
		return false, false, r.ErrDenied
	}
	var z infra.ZStackMachine
	var m capi.Machine
	var md capi.MachineDeployment
	if a.API.Get(ctx, t.Infrastructure, &z) != nil || z.UID != t.Subject.MachineInfrastructureUID {
		return false, false, r.ErrDenied
	}
	ref := metav1.GetControllerOf(&z)
	if ref == nil || a.API.Get(ctx, client.ObjectKey{Namespace: l.Namespace, Name: ref.Name}, &m) != nil || a.API.Get(ctx, client.ObjectKey{Namespace: l.Namespace, Name: l.Name + "-workers"}, &md) != nil {
		return false, false, r.ErrDenied
	}
	if !a.selected(ctx, p, l, h, original{Evidence: e, machine: &m, z: &z}, &md) || z.DeletionTimestamp == nil && !awaiting(&m) {
		return false, false, r.ErrDenied
	}
	absent, err := a.tag(ctx, f, t, w, false)
	return err == nil, absent, err
}

func hooked(rows []original) bool {
	return slices.ContainsFunc(rows, func(o original) bool {
		return o.PoolUID != "" && o.machine != nil && o.machine.Annotations[identity.RetirementHook] != ""
	})
}

// Complete an already selected worker using its original shrink claim.
// Unselected machines may release our annotation before whole-cluster drain.
func (a Controller) finishHooks(ctx context.Context, f *frame) error {
	req, err := a.request(ctx, f.Target)
	if err != nil || f.l.Binding != f.Binding {
		return r.ErrDenied
	}
	for _, o := range f.rows {
		if o.PoolUID == "" || o.machine == nil || o.machine.DeletionTimestamp == nil || o.machine.Annotations[identity.RetirementHook] == "" {
			continue
		}
		var md capi.MachineDeployment
		if o.z == nil || a.API.Get(ctx, client.ObjectKey{Namespace: f.l.Namespace, Name: f.l.Name + "-workers"}, &md) != nil {
			return r.ErrDenied
		}
		p := &approval.Plan{Target: f.Target, Generation: req.Generation}
		p.Request.Workers.Replicas = req.Spec.WorkerReplicas
		if !awaiting(o.machine) || !a.selected(ctx, p, f.l, f.h, o, &md) {
			return r.ErrDenied
		}
		return a.releaseWorker(ctx, f.l, f.h, o)
	}
	return a.releaseUnused(ctx, f.rows)
}
