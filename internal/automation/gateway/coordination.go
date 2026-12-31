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

package gateway

import (
	"context"
	"sync"
	"time"
)

// Coordination serializes sensitive phases in one manager, for one site.
// It never grants authority or replaces the persistent Pending checks.
type Coordination struct {
	site   Site
	mu     sync.Mutex
	active int
	owner  *turn
}

type turn struct {
	drained chan struct{}
	done    chan struct{}
}

// A borrow is scoped to the lifetime of one already admitted call.
// Access to active is protected by the site mutex.
type borrow struct {
	action Action
	active bool
}

type turnKey struct{ gate *Coordination }

func NewCoordination(site Site) *Coordination {
	return &Coordination{site: site}
}

// enter counts a borrow through cleanup. Give independent requests one
// bounded wait before resolution, but never queue a nested resolver: the
// owner may already be waiting for that loan to finish.
func (g *Coordination) enter(ctx context.Context, site Site, action Action) (context.Context, func(), bool) {
	if g == nil {
		return ctx, func() {}, true
	}
	key := turnKey{g}
	value := ctx.Value(key)
	scope, _ := value.(*turn)
	g.mu.Lock()
	if g.owner != nil && value == nil && site == g.site {
		done := g.owner.done
		g.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx, nil, false
		case <-time.After(2 * time.Second):
			return ctx, nil, false
		case <-done:
		}
		g.mu.Lock()
	}
	defer g.mu.Unlock()
	if g.site != site || ctx.Err() != nil {
		return ctx, nil, false
	}
	parent, _ := value.(*borrow)
	if parent != nil && !parent.active {
		return ctx, nil, false
	}
	// Revalidating an in-flight creation runs an independent authenticated
	// catalog read. It may complete while draining, never during the owner's
	// phase. A stale parent, another write, and unrelated reads cannot join.
	revalidation := g.owner != nil && g.owner.drained != nil && parent != nil &&
		parent.action == CreateVM && action == ResolveCatalog
	if g.owner != scope && !revalidation {
		return ctx, nil, false
	}
	g.active++
	var ticket *borrow
	if scope == nil {
		ticket = &borrow{action: action, active: true}
		ctx = context.WithValue(ctx, key, ticket)
	}
	return ctx, func() { g.leave(ticket) }, true
}

func (g *Coordination) leave(ticket *borrow) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if ticket != nil {
		ticket.active = false
	}
	g.active--
	if g.active == 0 && g.owner != nil && g.owner.drained != nil {
		close(g.owner.drained)
		g.owner.drained = nil
	}
}

// Exclusive blocks competing admissions while a short phase verifies
// closure. Only the owner's context and descendants may borrow in the phase.
// Existing loans exit independently, including through deferred recovery.
func Exclusive[T any](ctx context.Context, g *Coordination, work func(context.Context) (T, error)) (T, error) {
	var zero T
	if ctx.Err() != nil {
		return zero, ctx.Err()
	}
	if g == nil {
		return work(ctx)
	}
	key := turnKey{g}
	value := ctx.Value(key)
	scope, _ := value.(*turn)
	g.mu.Lock()
	if value != nil || g.owner != nil {
		reentrant := scope != nil && scope == g.owner
		g.mu.Unlock()
		if reentrant {
			return work(ctx)
		}
		return zero, ErrDenied
	}
	slot := &turn{done: make(chan struct{})}
	if g.active > 0 {
		slot.drained = make(chan struct{})
	}
	wait := slot.drained
	g.owner = slot
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		g.owner = nil
		close(slot.done)
		g.mu.Unlock()
	}()
	if wait != nil {
		select {
		case <-ctx.Done():
			return zero, ctx.Err()
		case <-time.After(8 * time.Second):
			return zero, ErrDenied
		case <-wait:
		}
	}
	if ctx.Err() != nil {
		return zero, ctx.Err()
	}
	owned, cancel := context.WithCancel(context.WithValue(ctx, key, slot))
	defer cancel()
	return work(owned)
}
