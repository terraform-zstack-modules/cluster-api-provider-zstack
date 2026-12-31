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

	"sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	r "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/retirement"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

var _ r.Source = Controller{}

func (a Controller) Apply(ctx context.Context, w r.Work) error {
	f, err := a.observe(ctx, w.Target)
	if err != nil || w.Revision == "" || w.Revision != f.Revision {
		return r.ErrDenied
	}
	if f.seal != nil {
		if w.Phase != r.Fence || w.Original != (r.Original{}) {
			return r.ErrDenied
		}
		return a.sealCreate(ctx, f)
	}
	if w.Phase == r.Fence && !f.Fenced && hooked(f.rows) {
		return a.finishHooks(ctx, f)
	}
	if w.Phase == r.Prune && w.Original == (r.Original{}) {
		return a.prune(ctx, f)
	}
	if w.Phase == r.Close {
		return r.ErrUnknown
	} // wait for the independent issuer
	var orig original
	for _, o := range f.rows {
		if o.original() == w.Original {
			orig = o
		}
	}
	m, ok := f.Machines[w.Original.Create.ID]
	if !ok || m.Original != w.Original || m.Inventory.State != c.Present || orig.machine == nil || orig.z == nil || m.Claim != nil {
		return r.ErrDenied
	}
	switch w.Phase {
	case r.Drain:
		if m.Drained {
			return r.ErrDenied
		}
		return a.drain(ctx, f, orig, w)
	case r.Detach:
		if m.MemberAbsent {
			return r.ErrDenied
		}
		return a.detach(ctx, f)
	case r.Isolate, r.Clear:
		return a.clear(ctx, f, m)
	case r.Revoke:
		// The protected join credentials must have independently expired or
		// been revoked by the issuing controller. Never delete unowned Secrets.
		if !m.Isolated || !a.Guest.Revoked(ctx, m.Target) {
			return r.ErrUnknown
		}
		return nil
	}
	return r.ErrDenied
}

func (a Controller) drain(ctx context.Context, f *frame, o original, w r.Work) error {
	if a.DrainConfig == nil {
		return r.ErrDenied
	}
	window, err := a.window(ctx, f.Binding, o.Create)
	if err != nil {
		return err
	}
	key := client.ObjectKeyFromObject(o.z)
	t, system, err := a.Guest.Target(ctx, key)
	if err != nil || t != f.Machines[o.Create.ID].Target {
		return r.ErrDenied
	}
	cfg, err := a.DrainConfig(ctx, f.l, f.h, system)
	if err != nil || cfg == nil || cfg.Insecure {
		return r.ErrDenied
	}
	defer clear(cfg.KeyData)
	d, err := r.NewDrainer(cfg, system, func(ctx context.Context, input r.Work) (identity.NodeEvidence, string, error) {
		v, e := a.load(ctx, w.Target)
		if e != nil || input != w || v.cm.ResourceVersion != f.cm.ResourceVersion || v.l != f.l || v.h.Revision != f.h.Revision || !time.Now().Before(f.ValidUntil) {
			return identity.NodeEvidence{}, "", r.ErrDenied
		}
		now, e := a.window(ctx, f.Binding, o.Create)
		live, sys, err := a.Guest.Target(ctx, key)
		if e != nil || now != window || err != nil || live != t || system != sys {
			return identity.NodeEvidence{}, "", r.ErrDenied
		}
		instance, e := a.Router.Lookup(ctx, v.Binding, o.Evidence)
		if e != nil {
			return identity.NodeEvidence{}, "", e
		}
		return identity.NodeEvidence{Operation: o.Create, Machine: o.machine, InfrastructureID: o.z.Spec.ProviderID, PinnedUID: t.Subject.NodeUID, Instance: instance}, t.Subject.BootID, nil
	})
	if err != nil {
		return err
	}
	done, err := d.Advance(ctx, w)
	if err != nil || !done {
		return err
	}
	f.state.Nodes[o.Create.ID] = progress{Target: t, System: system, Approval: window.ApprovalID, Drained: true}
	return a.save(ctx, f)
}

func (a Controller) detach(ctx context.Context, f *frame) error {
	controls := 0
	for _, o := range f.rows {
		m := f.Machines[o.Create.ID]
		if m.Inventory.State != c.Present {
			continue
		}
		if !m.Drained {
			return r.ErrDenied
		}
		if o.PoolUID == "" {
			controls++
		}
	}
	if controls != 1 {
		return r.ErrDenied
	}
	done, err := a.Endpoint.Detach(ctx, f.Target, f.l, f.h)
	if err != nil || !done {
		return err
	}
	for id, rec := range f.state.Nodes {
		if f.Machines[id].Inventory.State == c.Present {
			rec.Detached = true
			f.state.Nodes[id] = rec
		}
	}
	return a.save(ctx, f)
}

func (a Controller) clear(ctx context.Context, f *frame, m r.Machine) error {
	if !m.MemberAbsent || !m.Drained {
		return r.ErrDenied
	}
	w, err := a.window(ctx, f.Binding, m.Create)
	if err != nil {
		return err
	}
	absent, err := a.tag(ctx, f, m.Target, w, false)
	if err != nil {
		return err
	}
	if !absent {
		_, err = a.tag(ctx, f, m.Target, w, true)
		return err
	}
	// Guest residue requires fresh attestation. Never repeat the tag write.
	return a.Guest.Publish(ctx, m.Target)
}

func (a Controller) sealCreate(ctx context.Context, f *frame) error {
	target := createTarget(f.Binding, f.seal.Create)
	if !time.Now().Before(f.ValidUntil) || f.journal.FenceCreate(ctx, a.Site, target) != nil {
		return r.ErrUnknown
	}
	// A pre-existing rejection needs no machine patch. The next observation
	// still has to validate the seals before treating it as unsubmitted.
	rec, err := vm.ReadCreateRecord(f.seal.z)
	if err != nil {
		return r.ErrDenied
	}
	if rec.State == vm.Rejected {
		return nil
	}
	next, err := a.observe(ctx, f.Target)
	if err != nil || next.seal == nil || next.Revision != f.Revision || !next.journal.CreateFenced(ctx, a.Site, target) || !time.Now().Before(next.ValidUntil) {
		return r.ErrUnknown
	}
	return a.rejectCreate(ctx, *next.seal)
}

// rejectCreate runs only after the Gateway has durably excluded dispatch.
// Keep the finalizer and original intent for normal CAPI deletion.
func (a Controller) rejectCreate(ctx context.Context, o original) error {
	rec, err := vm.ReadCreateRecord(o.z)
	if err != nil || rec.Intent.Operation != o.Create || rec.State != vm.Claimed || !sealCandidate(o.z, rec) || o.z.DeletionTimestamp != nil {
		return r.ErrDenied
	}
	rec.State, rec.Delivery = vm.Rejected, vm.DeliveryVersion{}
	raw, err := vm.EncodeCreateRecord(rec)
	if err != nil {
		return r.ErrDenied
	}
	obj := o.z.DeepCopy()
	obj.Annotations[infra.CreateJournalAnnotation] = raw
	if a.API.Patch(ctx, obj, client.MergeFromWithOptions(o.z, client.MergeFromWithOptimisticLock{})) != nil {
		return r.ErrUnknown
	}
	return nil
}
