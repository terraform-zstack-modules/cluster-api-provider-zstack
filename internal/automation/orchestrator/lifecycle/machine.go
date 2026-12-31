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
	"time"

	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	strict "sigs.k8s.io/json"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/cleanup"
	g "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	nv "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/nodeverify"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/guest"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/guest/policy"
	r "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/retirement"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

func (a Controller) machines(ctx context.Context, f *frame) error {
	var keys []guest.TargetKey
	for _, o := range f.rows {
		m := r.Machine{Original: o.original(), Receipt: o.receipt(), Claim: o.Retirement}
		switch {
		case o.never:
			m = r.Machine{Original: o.original(), NeverSubmitted: true}
		case m.Claim != nil:
			retired, err := a.retired(ctx, f, o, m)
			if err != nil {
				return err
			}
			m = retired
		default:
			if o.machine == nil || o.z == nil || string(o.z.UID) != o.MachineInfrastructureUID || f.h.Revision == "" {
				return r.ErrUnknown
			}
			w, err := a.window(ctx, f.Binding, m.Create)
			if err != nil {
				return err
			}
			for _, deadline := range []time.Time{w.Closes, w.ValidUntil} {
				if deadline.Before(f.ValidUntil) {
					f.ValidUntil = deadline
				}
			}
			v, err := a.Router.Inventory(ctx, f.Binding, o.Evidence)
			if err != nil || v.State != c.Present {
				return r.ErrUnknown
			}
			m.Inventory = v
			keys = append(keys, guest.TargetKey{Infrastructure: client.ObjectKeyFromObject(o.z), Evidence: o.Evidence, Window: w})
		}
		f.Originals = append(f.Originals, m.Original)
		f.Machines[o.Create.ID] = m
	}
	if len(keys) == 0 {
		return nil
	}
	proof, err := a.Guest.Targets(ctx, f.l, f.h, keys, func(key guest.TargetKey, t nv.Target, system types.UID) (bool, error) {
		id := key.Evidence.Create.ID
		m := f.Machines[id]
		if t.Subject.Delivery.Create != m.Create || string(t.Subject.MachineInfrastructureUID) != key.Evidence.MachineInfrastructureUID || system == "" {
			return false, r.ErrDenied
		}
		m.Target = t
		rec := f.state.Nodes[id]
		if rec.Target == t && rec.System == system && rec.Approval == key.Window.ApprovalID {
			m.Drained = rec.Drained
			m.MemberAbsent = m.Drained && rec.Detached
		}
		if m.MemberAbsent {
			absent, e := a.tag(ctx, f, t, key.Window, false)
			if e != nil {
				return false, e
			}
			m.Isolated = absent
		}
		f.Machines[id] = m
		return m.Isolated, nil
	})
	if err != nil {
		return err
	}
	if len(proof) != len(keys) {
		return r.ErrDenied
	}
	for id, p := range proof {
		m := f.Machines[id]
		if m.Target != p.Target {
			return r.ErrDenied
		}
		m.TrustRevoked, m.Evidence = p.Revoked, p.Files
		f.Machines[id] = m
	}
	return nil
}

func (a Controller) tag(ctx context.Context, f *frame, t nv.Target, w policy.Window, remove bool) (bool, error) {
	d := t.Subject.Delivery
	target := g.Target{RequestUID: string(f.Target.UID), InfrastructureUID: string(f.Binding.InfrastructureUID), Create: d.Create, OperationID: w.RemoveID, TagUUID: t.Subject.TagUUID, Action: g.ReadOriginal, ReadOf: g.RemoveTag}
	if remove {
		if !w.AllowRemove {
			return false, r.ErrDenied
		}
		target.Action, target.ReadOf = g.RemoveTag, ""
	}
	svc, err := a.Router.Maintenance(f.Binding, a.Site.AccountUUID, d, func(ctx context.Context, v g.Target) bool {
		live, e := a.window(ctx, f.Binding, d.Create)
		if v != target || e != nil || live != w {
			return false
		}
		if f.scale != nil {
			var req infra.ZStackClusterRequest
			return !remove && a.API.Get(ctx, f.Target.Key, &req) == nil && req.UID == f.Target.UID && req.Generation == f.scale.Generation && req.DeletionTimestamp == nil
		}
		_, e = a.request(ctx, f.Target)
		return e == nil
	})
	if err != nil {
		return false, r.ErrDenied
	}
	result, err := svc.Execute(ctx, g.Command{Target: target})
	if err != nil {
		return false, r.ErrUnknown
	}
	if remove {
		return false, nil
	}
	if result.Outcome != c.Completed || result.PlatformCopy == vm.CopyUnknown {
		return false, r.ErrUnknown
	}
	return result.PlatformCopy == vm.CopyUnreadable, nil
}

func (a *Controller) Cancellation(ctx context.Context, t nv.Target) (bool, bool, error) {
	if a == nil || a.Guest == nil || a.Guest.Load == nil {
		return false, false, r.ErrDenied
	}
	op := t.Subject.Delivery.Create
	rows, err := g.ReadEvidence(ctx, a.API, client.ObjectKey{Namespace: a.Policy.Namespace, Name: g.EvidenceName}, a.EvidenceUID)
	if err != nil {
		return false, false, err
	}
	for _, e := range rows {
		if e.Create != op || e.Site != a.Site || e.TagUUID != t.Subject.TagUUID || e.MachineInfrastructureUID != string(t.Subject.MachineInfrastructureUID) {
			continue
		}
		p, l, h, err := a.Guest.Load(ctx, types.UID(e.RequestUID))
		if err != nil || l.ClusterUID != types.UID(op.Binding.ClusterUID) || l.InfrastructureUID != types.UID(e.InfrastructureUID) {
			return false, false, r.ErrDenied
		}
		if p != nil {
			return a.scaleEvidence(ctx, p, l, h, e, t)
		}
		if _, err = a.request(ctx, h.Target); err != nil {
			return false, false, err
		}
		f := &frame{Snapshot: r.Snapshot{Binding: l.Binding, Target: h.Target}}
		if a.journal(ctx, f) != nil {
			return false, false, r.ErrDenied
		}
		rec := f.state.Nodes[op.ID]
		w, err := a.window(ctx, l.Binding, op)
		if err != nil {
			return false, false, err
		}
		if !rec.Drained || !rec.Detached || rec.Target != t || rec.Approval != w.ApprovalID {
			return false, false, nil
		}
		if _, err = a.fence(ctx, h.Target); err != nil {
			return false, false, err
		}
		absent, err := a.tag(ctx, f, t, w, false)
		return err == nil, absent, err
	}
	return false, false, r.ErrDenied
}

func (a Controller) retired(ctx context.Context, f *frame, o original, m r.Machine) (r.Machine, error) {
	if o.machine != nil || o.z != nil {
		return m, r.ErrUnknown
	}
	v := o.Recycle
	if f.h.Revision != "" {
		result, err := a.Router.Confirm(ctx, f.Binding, a.Site.AccountUUID, o.NetworkID, m.Original, *m.Claim)
		if err != nil {
			return m, err
		}
		v = &result
	}
	if v == nil || v.State != c.InRecycleBin || v.RootVolumeUUID != o.RootUUID || v.Binding != m.Create.Binding || v.ImageID != o.ImageID {
		return m, r.ErrUnknown
	}
	m.Inventory = *v
	// Scaled-down machines no longer hold a guest identity. Their protected
	// retirement requires completed machine cleanup and the independent VM
	// and root disposition above. The CP must also have a detach receipt.
	entry := f.state.Nodes[m.Create.ID]
	if !entry.Detached || !entry.Drained || entry.Target.Subject.Delivery.Create != m.Create || entry.Approval == "" || entry.System == "" {
		return m, r.ErrDenied
	}
	if !a.historyCleanup(ctx, o, entry, &m) {
		return m, r.ErrDenied
	}
	m.Drained = entry.Drained
	m.MemberAbsent = entry.Detached
	return m, nil
}

// A retained publication proves past cancellation only. It cannot be used
// as current authorization for a new deletion or another delivery.
func (a Controller) historyCleanup(ctx context.Context, o original, entry progress, m *r.Machine) bool {
	files, ok := a.retainedPair(ctx, o)
	return ok && archived(files, o, entry, m)
}
func (a Controller) retainedPair(ctx context.Context, o original) (files reg.CleanupFiles, ok bool) {
	var sec core.Secret
	if a.Guest == nil || a.Guest.CleanupUID == "" || a.API.Get(ctx, client.ObjectKey{Namespace: a.Policy.Namespace, Name: cleanup.SecretName}, &sec) != nil || sec.UID != a.Guest.CleanupUID || sec.DeletionTimestamp != nil || sec.Type != core.SecretTypeOpaque {
		return files, false
	}

	id := o.Create.Binding.VMUUID
	if _, pending := sec.Data[id+".pending"]; pending {
		return files, false
	}
	for suffix, dst := range map[string]any{".grant.json": &files.Grant, ".guest.json": &files.Guest} {
		if bad, err := strict.UnmarshalStrict(sec.Data[id+suffix], dst); err != nil || len(bad) != 0 {
			return files, false
		}
	}
	return files, true
}

func archived(files reg.CleanupFiles, o original, entry progress, m *r.Machine) bool {
	grant, v := files.Grant, files.Guest
	ref := grant.Ref
	if !grant.Cancel || !grant.FullRead || grant.Assurance != v.Assurance || grant.Assurance.CollectionID == "" || grant.NodeUID == "" || grant.NodeUID != v.NodeUID || ref != v.Ref || ref.Delivery.Create != o.Create || ref.Delivery.ImageID != o.ImageID || ref.Delivery.NetworkID != o.NetworkID || ref.TagUUID != o.TagUUID || ref.MachineInfrastructureUID != types.UID(o.MachineInfrastructureUID) || ref.Account != o.Site.AccountUUID {
		return false
	}
	if entry.Drained && (entry.Target.Subject.NodeUID != grant.NodeUID || entry.Target.Subject.BootID != grant.Assurance.BootID || entry.Target.Subject.Delivery != ref.Delivery) {
		return false
	}
	m.Isolated = v.Protected && v.Isolated && v.DeliveryStopped && v.PlatformChannel == wire.Absent && v.OriginalChannel == wire.Absent
	m.TrustRevoked = v.CredentialsInvalid
	return m.Isolated && m.TrustRevoked && v.AuditID != "" && !v.ObservedAt.IsZero() && !v.ObservedAt.After(time.Now())
}
