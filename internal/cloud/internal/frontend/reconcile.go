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

package frontend

import (
	"context"
	"slices"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

type state struct {
	grant    Grant
	network  Network
	snapshot Snapshot
}

func (e *Endpoint) read(ctx context.Context, t Target) (state, c.Reason) {
	var out state
	if e == nil || e.inventory == nil || e.controls.Resolve == nil || e.controls.Client == nil {
		return out, c.PermissionUnknown
	}
	if reason := t.check(e.platform); reason != c.NoFailure {
		return out, reason
	}
	g, r := e.controls.Resolve(ctx, t)
	if r != c.NoFailure {
		return out, r
	}
	if r = g.check(t); r != c.NoFailure {
		return out, r
	}
	n, r := e.inventory.Network(ctx, t.Key)
	if r != c.NoFailure {
		return out, r
	}
	if r = g.checkNetwork(n); r != c.NoFailure {
		return out, r
	}
	s, r := e.controls.Client.Read(ctx, t)
	if r != c.NoFailure {
		return out, r
	}
	if s.Target != t || s.GrantID != g.GrantID {
		return out, c.ScopeMismatch
	}
	if !s.PassThrough || !s.Exclusive || s.DelegateMembers != g.DelegateMembers {
		return out, c.PermissionDenied
	}
	if !valid(s.Revision) || s.Members == nil {
		return out, c.InvalidResponse
	}
	if ctx.Err() != nil {
		return out, c.Timeout
	}
	n.Ranges = slices.Clone(n.Ranges)
	s.Members = slices.Clone(s.Members)
	return state{g, n, s}, g.check(t)
}

// Preflight validates the independently reserved address before any VM exists.
func (e *Endpoint) Preflight(ctx context.Context, t Target) c.Reason {
	s, r := e.read(ctx, t)
	if r != c.NoFailure {
		return r
	}
	if s.grant.DelegateMembers {
		return c.NoFailure
	}
	// Read-only frontends are useful only when the approved mapping already exists.
	p := s.grant.Plan
	attached, r := s.snapshot.contains(p.New)
	if r != c.NoFailure {
		return r
	}
	if !attached || !s.grant.validPlan(p, s.network) {
		return c.PermissionDenied
	}
	old, r := s.snapshot.contains(p.Old)
	if old || r != c.NoFailure {
		return c.Conflict
	}
	if r = e.checkMembers(ctx, t, p, false); r != c.NoFailure {
		return r
	}
	return e.controls.Healthy(ctx, t, t.Address)
}

// An address, VM, NIC or Machine collision cannot authorize adoption or removal.
func (s Snapshot) contains(m Member) (bool, c.Reason) {
	if m == (Member{}) {
		return false, c.NoFailure
	}
	found := false
	for _, item := range s.Members {
		if !overlap(item, m) {
			continue
		}
		if item != m || found {
			return false, c.Conflict
		}
		found = true
	}
	return found, c.NoFailure
}

func (e *Endpoint) verifyMembers(ctx context.Context, t Target, p Plan, oldAttached bool) c.Reason {
	if oldAttached {
		if r := e.inventory.VerifyMember(ctx, t.Key, p.Old, false); r != c.NoFailure {
			return r
		}
	}
	if p.New == (Member{}) {
		return c.NoFailure
	}
	return e.inventory.VerifyMember(ctx, t.Key, p.New, true)
}

func (e *Endpoint) checkMembers(ctx context.Context, t Target, p Plan, oldAttached bool) c.Reason {
	if r := e.verifyMembers(ctx, t, p, oldAttached); r != c.NoFailure || p.New == (Member{}) {
		return r
	}
	if e.controls.Healthy == nil {
		return c.PermissionUnknown
	}
	return e.controls.Healthy(ctx, t, p.New.Address)
}

// Reconcile advances at most one member change. A successful Apply still needs
// a new inventory read. A lost result never authorizes a different plan.
func (e *Endpoint) Reconcile(ctx context.Context, t Target, p Plan) (bool, c.Reason) {
	prior, r := e.read(ctx, t)
	if r != c.NoFailure {
		return false, r
	}
	if !prior.grant.validPlan(p, prior.network) {
		return false, c.PermissionDenied
	}
	old, r := prior.snapshot.contains(p.Old)
	if r != c.NoFailure {
		return false, r
	}
	next, r := prior.snapshot.contains(p.New)
	if r != c.NoFailure {
		return false, r
	}
	add := p.New != (Member{}) && !next
	if (add || old) && !prior.grant.DelegateMembers {
		return false, c.PermissionDenied
	}
	if r = e.checkMembers(ctx, t, p, old); r != c.NoFailure {
		return false, r
	}
	if next {
		// Verify that the listener still serves the original client before
		// withdrawing the old member and again on the final observation.
		if r = e.controls.Healthy(ctx, t, t.Address); r != c.NoFailure {
			return false, r
		}
	}
	latest, r := e.read(ctx, t)
	if r != c.NoFailure {
		return false, r
	}
	if latest.grant != prior.grant || latest.snapshot.Revision != prior.snapshot.Revision ||
		!slices.Equal(latest.snapshot.Members, prior.snapshot.Members) ||
		!slices.Equal(latest.network.Ranges, prior.network.Ranges) ||
		!latest.grant.validPlan(p, latest.network) {
		return false, c.Conflict
	}
	// Probes can block. Recheck the exact VM, NIC and authorization after
	// them, without another probe between this check and the fenced write.
	if r = e.verifyMembers(ctx, t, p, old); r != c.NoFailure {
		return false, r
	}
	current, r := e.controls.Resolve(ctx, t)
	if r != c.NoFailure {
		return false, r
	}
	if ctx.Err() != nil {
		return false, c.Timeout
	}
	if current != prior.grant || current.check(t) != c.NoFailure {
		return false, c.PermissionDenied
	}
	if !add && !old {
		return true, c.NoFailure
	}
	change := Change{Target: t, GrantID: current.GrantID, Revision: latest.snapshot.Revision, PlanID: p.ID, Member: p.Old}
	if add {
		change.Add = true
		change.Member = p.New
	}
	return false, e.controls.Client.Apply(ctx, change)
}

// CheckAddress only validates the operator's independently managed reservation
// against live inventory. It grants no membership authority and makes no claim
// about backend readiness. This can run before the first API server exists.
func (e *Endpoint) CheckAddress(ctx context.Context, g Grant) c.Reason {
	if e == nil || e.inventory == nil || g.DelegateMembers || g.Plan != (Plan{}) {
		return c.PermissionDenied
	}
	t := g.Target
	if reason := t.check(e.platform); reason != c.NoFailure {
		return reason
	}
	if reason := g.check(t); reason != c.NoFailure {
		return reason
	}
	n, r := e.inventory.Network(ctx, t.Key)
	if r != c.NoFailure {
		return r
	}
	if r = g.checkNetwork(n); r != c.NoFailure {
		return r
	}
	if ctx.Err() != nil {
		return c.Timeout
	}
	return g.check(t)
}
