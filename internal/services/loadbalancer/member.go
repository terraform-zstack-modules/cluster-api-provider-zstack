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

// Package loadbalancer implements the administrator side of delegated
// membership. It has no operation for changing the external listener.
package loadbalancer

import (
	"context"
	"crypto/rand"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

// Record is a consistent projection of one listener and the selected grant.
// All grants for this listener share ONE revision and member set. A receipt
// belongs to just this immutable grant and plan, never to another generation.
type Record struct {
	Grant          cloud.Grant
	Snapshot       cloud.Snapshot
	Added, Removed bool
}

// Store must serialize Update across all writers to a listener, including
// the administrator. Run the callback on the latest isolated record inside
// the transaction. On success atomically commit members and receipts with a
// fresh non-reusable revision before grant expiry. Fence competing writes
// to either member of an in-flight replacement. Never commit on rejection.
// Read must observe the same authoritative data plane, including revocations.
type Store interface {
	Read(context.Context, cloud.Target, string) (Record, c.Reason)
	Update(context.Context, cloud.Target, string, func(*Record) c.Reason) c.Reason
}

// Client is pinned to one approved intent. Concurrent operations may have
// separate grants against the same listener. A new plan requires a new ID.
type Client struct {
	Store Store
	Grant cloud.Grant
}

var _ cloud.Client = Client{}

func (cl Client) check(ctx context.Context, r Record) c.Reason {
	g, s := cl.Grant, r.Snapshot
	if ctx.Err() != nil {
		return c.Timeout
	}
	if g != r.Grant || g.Target != s.Target || g.GrantID != s.GrantID {
		return c.ScopeMismatch
	}
	if strings.TrimSpace(g.GrantID) == "" || !time.Now().Before(g.ValidUntil) || !g.Exclusive || !s.Exclusive ||
		!s.PassThrough || g.DelegateMembers != s.DelegateMembers {
		return c.PermissionDenied
	}
	if strings.TrimSpace(s.Revision) == "" || s.Members == nil {
		return c.InvalidResponse
	}
	return c.NoFailure
}

func (cl Client) Read(ctx context.Context, t cloud.Target) (cloud.Snapshot, c.Reason) {
	if cl.Store == nil || t != cl.Grant.Target {
		return cloud.Snapshot{}, c.ScopeMismatch
	}
	r, reason := cl.Store.Read(ctx, t, cl.Grant.GrantID)
	if reason == c.NoFailure {
		reason = cl.check(ctx, r)
	}
	if reason != c.NoFailure {
		return cloud.Snapshot{}, reason
	}
	r.Snapshot.Members = slices.Clone(r.Snapshot.Members)
	return r.Snapshot, c.NoFailure
}

func (cl Client) Resolve(ctx context.Context, t cloud.Target) (cloud.Grant, c.Reason) {
	if _, reason := cl.Read(ctx, t); reason != c.NoFailure {
		return cloud.Grant{}, reason
	}
	return cl.Grant, c.NoFailure
}

func (cl Client) Apply(ctx context.Context, x cloud.Change) c.Reason {
	g := cl.Grant
	if cl.Store == nil || x.Target != g.Target || x.GrantID != g.GrantID || x.PlanID != g.Plan.ID {
		return c.ScopeMismatch
	}
	expected := g.Plan.Old
	if x.Add {
		expected = g.Plan.New
	}
	b := x.Member.Binding
	if !g.DelegateMembers || strings.TrimSpace(x.PlanID) == "" || expected != x.Member || expected == (cloud.Member{}) ||
		b.Scope != g.Target.Key.Scope || b.ClusterUID != g.Target.Key.ClusterUID || b.MachineUID == "" || b.VMUUID == "" || x.Member.NICID == "" || x.Member.Address == "" {
		return c.PermissionDenied
	}
	return cl.Store.Update(ctx, x.Target, x.GrantID, func(r *Record) c.Reason {
		if reason := cl.check(ctx, *r); reason != c.NoFailure {
			return reason
		}
		if x.Revision != r.Snapshot.Revision {
			return c.Conflict
		}
		return r.change(x)
	})
}

func index(items []cloud.Member, m cloud.Member) (int, bool) {
	pos := -1
	for i, v := range items {
		if v.Address == m.Address || v.NICID == m.NICID || v.Binding.VMUUID == m.Binding.VMUUID || v.Binding.MachineUID == m.Binding.MachineUID {
			if pos >= 0 || v != m {
				return -1, false
			}
			pos = i
		}
	}
	return pos, true
}

func (r *Record) change(x cloud.Change) c.Reason {
	items, p := r.Snapshot.Members, r.Grant.Plan
	pos, ok := index(items, x.Member)
	if !ok {
		return c.Conflict
	}
	if x.Add {
		if r.Added || r.Removed || pos >= 0 {
			return c.Conflict
		}
		if p.Old != (cloud.Member{}) {
			// Replacement cannot become an initial attachment after a
			// competing plan retired the approved original member.
			if prior, valid := index(append(slices.Clone(items), x.Member), p.Old); !valid || prior < 0 {
				return c.Conflict
			}
		}
		r.Snapshot.Members = append(slices.Clone(items), x.Member)
		r.Added = true
		return c.NoFailure
	}
	if r.Removed || pos < 0 {
		return c.Conflict
	}
	if p.New != (cloud.Member{}) {
		next, valid := index(items, p.New)
		if !valid || next < 0 || next == pos {
			return c.Conflict
		}
	}
	r.Snapshot.Members = slices.Delete(slices.Clone(items), pos, pos+1)
	r.Removed = true
	return c.NoFailure
}

// Listener is the sole owner of a local, in-process TCP router's member
// table. Do not use it as a cache of an external LB or in multiple replicas.
// Initial grants must be supplied by the listener administrator. A restart
// requires new authorization and a new inventory.
type Listener struct {
	mu      sync.RWMutex
	table   cloud.Snapshot
	entries map[string]Record
}

func NewListener(s cloud.Snapshot, grants ...cloud.Grant) (*Listener, c.Reason) {
	if s.Members == nil || s.GrantID != "" || !s.Exclusive || !s.PassThrough {
		return nil, c.InvalidRequest
	}
	s.Members = slices.Clone(s.Members)
	s.Revision = rand.Text()
	l := &Listener{table: s, entries: make(map[string]Record)}
	for _, g := range grants {
		if _, ok := l.entries[g.GrantID]; ok || g.Target != s.Target || g.GrantID == "" || g.DelegateMembers != s.DelegateMembers {
			return nil, c.InvalidRequest
		}
		l.entries[g.GrantID] = Record{Grant: g}
	}
	return l, c.NoFailure
}

// Inventory is also the routing table used when accepting TCP connections.
func (l *Listener) Inventory() cloud.Snapshot {
	l.mu.RLock()
	defer l.mu.RUnlock()
	s := l.table
	s.Members = slices.Clone(s.Members)
	return s
}

func (l *Listener) load(ctx context.Context, t cloud.Target, id string) (Record, c.Reason) {
	if ctx.Err() != nil {
		return Record{}, c.Timeout
	}
	r, ok := l.entries[id]
	if !ok || t != l.table.Target || !time.Now().Before(r.Grant.ValidUntil) {
		return Record{}, c.PermissionDenied
	}
	r.Snapshot = l.table
	r.Snapshot.Members = slices.Clone(l.table.Members)
	r.Snapshot.GrantID = id
	return r, c.NoFailure
}

func (l *Listener) Read(ctx context.Context, t cloud.Target, id string) (Record, c.Reason) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.load(ctx, t, id)
}

func (l *Listener) Update(ctx context.Context, t cloud.Target, id string, edit func(*Record) c.Reason) c.Reason {
	l.mu.Lock()
	defer l.mu.Unlock()
	r, why := l.load(ctx, t, id)
	if why != c.NoFailure {
		return why
	}
	if l.pending(id, r.Grant.Plan.Old) {
		return c.Conflict
	}
	if why = edit(&r); why != c.NoFailure {
		return why
	}
	next := slices.Clone(r.Snapshot.Members)
	rev := rand.Text()
	original, why := l.load(ctx, t, id)
	if why != c.NoFailure {
		return why
	}
	original.Snapshot = cloud.Snapshot{}
	original.Added, original.Removed = r.Added, r.Removed
	l.entries[id] = original
	l.table.Revision, l.table.Members = rev, next
	return c.NoFailure
}

// During overlap an unrelated replacement or removal must not withdraw
// either side. A revoked, unfinished replacement needs administrator review.
func (l *Listener) pending(id string, old cloud.Member) bool {
	if old == (cloud.Member{}) {
		return false
	}
	for other, r := range l.entries {
		p := r.Grant.Plan
		if id != other && r.Added && !r.Removed && p.Old != (cloud.Member{}) && (p.Old == old || p.New == old) {
			return true
		}
	}
	return false
}

// Revoke fences the grant without deleting the frontend or its members.
func (l *Listener) Revoke(id string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if r, ok := l.entries[id]; ok {
		r.Grant.ValidUntil = time.Time{}
		l.entries[id] = r
	}
}
