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
	"maps"
	"slices"
	"time"

	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
	g "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	r "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/retirement"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
)

// A handoff is a receipt for a completed cancellation, never a grant.
// Only the pinned cancellation ledger can attest the time of the check.
type handoff struct {
	Scale  bool
	At     time.Time
	Digest string
}
type proof struct {
	o     original
	pair  *reg.CleanupFiles
	scale bool
}

func (p proof) matches(f *frame, at time.Time) bool {
	o := p.o
	n := f.state.Nodes[o.Create.ID]
	if p.pair == nil || n.System == "" || n.Approval == "" || !n.Drained || !n.Detached || n.Target.Subject.BootID == "" ||
		n.Target.Subject.MachineInfrastructureUID != types.UID(o.MachineInfrastructureUID) || n.Target.Subject.TagUUID != o.TagUUID ||
		n.Target.Subject.Account != o.Site.AccountUUID || !archived(*p.pair, o, n, &r.Machine{}) {
		return false
	}
	v := p.pair.Guest
	return !at.IsZero() && !at.After(time.Now()) && !at.Before(v.ObservedAt) && at.Before(v.ValidUntil) &&
		v.ValidUntil.Sub(v.ObservedAt) <= wire.MaxAge && !v.ValidUntil.After(p.pair.Grant.ValidUntil) &&
		p.pair.Grant.AllowIsolate && v.IsolationAccepted && v.StopStartVerified && v.Assurance.Revision != "" &&
		(v.Outcome == wire.Pending || v.Outcome == wire.Consumed || v.Outcome == wire.Failed || v.Outcome == wire.Expired)
}

func (a Controller) fingerprint(f *frame, p proof, at time.Time) string {
	o := p.o
	return digest([]any{a.CancelUID, a.EvidenceUID, a.Guest.CleanupUID, a.Guest.GuestEvidenceUID, f.Target, f.Binding, f.state.Nodes[o.Create.ID],
		o.original(), o.Site, o.RootUUID, o.PoolUID, o.TagDigest, p.pair, p.scale, at})
}

func (a Controller) sealed(f *frame, p proof) bool {
	s, ok := f.state.Handoffs[p.o.Create.ID]
	return ok && s.Digest != "" && s.Scale == p.scale && p.matches(f, s.At) && s.Digest == a.fingerprint(f, p, s.At)
}

// Batch all live originals in one optimistic write. Lost responses require a
// fresh observation. A restart with the same checked set does not rewrite it.
func (a Controller) seal(ctx context.Context, f *frame, items []proof) error {
	now := time.Now().UTC()
	next := map[string]handoff{}
	for _, p := range items {
		id := p.o.Create.ID
		if !r.HandoffReady(p.pair, f.ValidUntil) || !p.matches(f, now) {
			return r.ErrDenied
		}
		if a.sealed(f, p) {
			continue
		}
		d := a.fingerprint(f, p, now)
		if d == "" {
			return r.ErrDenied
		}
		next[id] = handoff{Scale: p.scale, At: now, Digest: d}
	}
	if len(next) == 0 {
		return ctx.Err()
	}
	if f.state.Handoffs == nil {
		f.state.Handoffs = map[string]handoff{}
	}
	maps.Copy(f.state.Handoffs, next)
	return a.save(ctx, f)
}

func (a Controller) RecordHandoff(ctx context.Context, s r.Snapshot) error {
	if !s.Fenced || s.Owner != a.Owner || s.JournalRevision == "" || s.Revision == "" || !time.Now().Before(s.ValidUntil) {
		return r.ErrDenied
	}
	if _, err := a.request(ctx, s.Target); err != nil {
		return err
	}
	f := &frame{Snapshot: s}
	if a.journal(ctx, f) != nil || f.cm.ResourceVersion != s.JournalRevision {
		return r.ErrDenied
	}
	byID, err := a.origins(ctx)
	if err != nil {
		return err
	}
	var items []proof
	for id, m := range s.Machines {
		if m.NeverSubmitted || m.Inventory.State == c.InRecycleBin {
			continue
		}
		o := byID[id]
		if !m.Drained || !m.Isolated || !m.MemberAbsent || !m.TrustRevoked || m.Claim != nil || m.Inventory.State != c.Present ||
			o.original() != m.Original || o.Site != a.Site || o.RequestUID != string(s.Target.UID) || o.InfrastructureUID != string(s.Binding.InfrastructureUID) ||
			o.RootUUID != m.Inventory.RootVolumeUUID || o.Retirement != nil || f.state.Nodes[id].Target != m.Target {
			return r.ErrDenied
		}
		items = append(items, proof{o: o, pair: m.Evidence})
	}
	return a.seal(ctx, f, items)
}

func (a Controller) origins(ctx context.Context) (map[string]original, error) {
	rows, err := g.ReadEvidence(ctx, a.API, client.ObjectKey{Namespace: a.Policy.Namespace, Name: g.EvidenceName}, a.EvidenceUID)
	if err != nil {
		return nil, r.ErrDenied
	}
	out := map[string]original{}
	for _, e := range rows {
		out[e.Create.ID] = original{Evidence: e}
	}
	return out, nil
}

// ConfirmHandoff must run before borrowing the retirement session. Reopen the
// workload, verify the live node, revoked credentials and absent original tag.
func (a Controller) ConfirmHandoff(ctx context.Context, z *infra.ZStackMachine, create vm.CreateRecord) bool {
	f, o, ok := a.handoffState(ctx, z, create)
	if !ok {
		return false
	}
	n := f.state.Nodes[o.Create.ID]
	return a.Guest.RecheckCancellation(ctx, n.Target, n.System, o.TaskID) && ctx.Err() == nil
}

// RecheckHandoff runs inside the borrowed session. Only direct management
// reads are allowed. The session itself supplies the just-inspected root.
func (a Controller) RecheckHandoff(ctx context.Context, z *infra.ZStackMachine, create vm.CreateRecord, rootUUID string) bool {
	_, o, ok := a.handoffState(ctx, z, create)
	return ok && rootUUID != "" && rootUUID == o.RootUUID && ctx.Err() == nil
}

func (a Controller) handoffOrigin(ctx context.Context, z *infra.ZStackMachine, create vm.CreateRecord) (original, bool) {
	if a.API == nil || a.Guest == nil || z == nil || z.DeletionTimestamp == nil || z.UID == "" || z.ResourceVersion == "" || !slices.Contains(z.Finalizers, infra.MachineFinalizer) {
		return original{}, false
	}
	op := create.Intent.Operation
	rec, err := vm.ReadCreateRecord(z)
	_, claimed := z.Annotations[infra.RetireClaimAnnotation]
	if err != nil || claimed || rec != create || rec.State != vm.Claimed || !rec.Delivery.Valid() || rec.Parameters != z.Spec.MachineParameters || z.Spec.ProviderID != identity.ProviderID(op.Binding) || z.Status.VMUUID != op.Binding.VMUUID {
		return original{}, false
	}
	origins, err := a.origins(ctx)
	o := origins[op.ID]
	if err != nil || o.Create != op || o.Site != a.Site || o.MachineInfrastructureUID != string(z.UID) || o.Retirement != nil || o.RequestUID == "" || o.TagUUID == "" || o.ImageID != rec.Parameters.ImageID || o.NetworkID != rec.Parameters.NetworkID {
		return original{}, false
	}
	return o, true
}

func (a Controller) handoffState(ctx context.Context, z *infra.ZStackMachine, create vm.CreateRecord) (*frame, original, bool) {
	o, ok := a.handoffOrigin(ctx, z, create)
	if !ok {
		return nil, original{}, false
	}
	op := create.Intent.Operation
	ref := meta.GetControllerOf(z)
	var m capi.Machine
	if ref == nil || ref.Kind != machineKind || string(ref.UID) != op.Binding.MachineUID || a.API.Get(ctx, client.ObjectKey{Namespace: z.Namespace, Name: ref.Name}, &m) != nil || m.UID != ref.UID || m.DeletionTimestamp == nil || m.Spec.InfrastructureRef.Name != z.Name || m.Annotations[identity.RetirementHook] != "" {
		return nil, original{}, false
	}
	target := approval.Target{UID: types.UID(o.RequestUID), Key: client.ObjectKey{Namespace: z.Namespace, Name: m.Spec.ClusterName}}
	h, err := a.Registration.ReadOriginal(ctx, target)
	b := lease.Binding{RequestUID: target.UID, ClusterUID: h.ClusterUID, InfrastructureUID: h.InfrastructureUID}
	if err != nil || !o.valid(b, h) || h.Target != target || h.Binding != a.Guest.Subject.Binding || h.PolicyUID != a.Owner.PolicyUID || !time.Now().Before(h.Until) {
		return nil, original{}, false
	}
	f := &frame{Snapshot: r.Snapshot{Binding: b, Target: target}, h: h}
	if a.journal(ctx, f) != nil {
		return nil, original{}, false
	}
	n := f.state.Nodes[op.ID]
	s := f.state.Handoffs[op.ID]
	files, ok := a.retainedPair(ctx, o)
	if !ok || !a.sealed(f, proof{o: o, pair: &files, scale: s.Scale}) || n.Target.Infrastructure != client.ObjectKeyFromObject(z) || string(n.Target.Subject.NodeUID) != z.Annotations[infra.NodeUIDAnnotation] || n.Target.Subject.Delivery.Version != create.Delivery {
		return nil, original{}, false
	}
	o.z, o.machine = z, &m
	if !a.terminating(ctx, f, o, s.Scale) || !a.authorized(ctx, f, o, n.Approval) {
		return nil, original{}, false
	}
	return f, o, true
}

func (a Controller) terminating(ctx context.Context, f *frame, o original, scale bool) bool {
	var req infra.ZStackClusterRequest
	var cluster capi.Cluster
	if a.API.Get(ctx, f.Target.Key, &req) != nil || req.UID != f.Target.UID || !slices.Contains(req.Finalizers, infra.RequestFinalizer) || a.API.Get(ctx, f.Target.Key, &cluster) != nil || cluster.UID != f.Binding.ClusterUID {
		return false
	}
	owner, err := webhook.ReadRequestOwner(&req)
	if err != nil || owner != a.Owner {
		return false
	}
	if !scale {
		return req.DeletionTimestamp != nil && cluster.DeletionTimestamp != nil
	}
	var md capi.MachineDeployment
	if cluster.DeletionTimestamp != nil || o.PoolUID == "" || a.API.Get(ctx, client.ObjectKey{Namespace: req.Namespace, Name: req.Name + "-workers"}, &md) != nil {
		return false
	}
	p := &approval.Plan{Target: f.Target, Generation: req.Generation}
	p.Request.Workers.Replicas = req.Spec.WorkerReplicas
	return a.selected(ctx, p, lease.Lease{Binding: f.Binding}, f.h, o, &md)
}

func (a Controller) authorized(ctx context.Context, f *frame, o original, approvalID string) bool {
	w, err := a.window(ctx, f.Binding, o.Create)
	if err != nil || w.ApprovalID != approvalID || w.ApprovalID == f.h.ApprovalID {
		return false
	}
	permits, err := g.ReadPermits(ctx, a.API, a.Policy, a.PolicyUID)
	if err != nil {
		return false
	}
	t := g.Target{RequestUID: o.RequestUID, InfrastructureUID: o.InfrastructureUID, Create: o.Create, OperationID: vm.RetireOperation(o.Create).ID, RootUUID: o.RootUUID, Action: g.RetireVM}
	found := false
	for _, p := range permits {
		if p.Target.Create != o.Create {
			continue
		}
		switch p.Target.Action {
		case g.StartVM, g.StopVM, g.CreateVM:
			if time.Now().Before(p.ValidUntil) {
				return false
			}
		case g.RetireVM:
			if found || p.Target != t || p.Site != o.Site || p.Binding != f.h.Binding || p.ApprovalID != approvalID || p.Capabilities != c.Allowed || p.ImageID != o.ImageID || p.NetworkID != o.NetworkID || !time.Now().Before(p.ValidUntil) {
				return false
			}
			found = true
		}
	}
	return found && ctx.Err() == nil
}
