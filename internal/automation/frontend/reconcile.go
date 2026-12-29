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

// Package frontend manages one delegated change on a borrowed TCP listener.
package frontend

import (
	"context"
	"time"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/zstack"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/zsvirt"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
)

// Authority must be an uncached lease.Manager. Neither lookup can allocate.
type Authority interface {
	Current(context.Context, *approval.Plan) (lease.Lease, error)
	Retiring(context.Context, approval.Target) (lease.Lease, error)
}

var _ Authority = lease.Manager{}

// Delegation is supplied by the trusted site. One immutable grant per plan.
// Retiring grants are remove-only, and cannot be reused on an active request.
type Delegation struct {
	Binding                          lease.Binding
	AccountUUID, ReservationRevision string
	Retiring                         bool
	Grant                            cloud.Grant
}

// Credentials keeps the listener control plane separate from the API server.
type Credentials = cloud.EndpointIdentity

// Creation pairs a protected operation with its own verified outcome and
// the immutable network from its intent. Never derive these from VM status.
type Creation struct {
	Operation c.Operation
	Receipt   c.Receipt
	// OriginalTaskID comes from the protected submission for Operation.
	// It is empty for direct synchronous success, never copied from Receipt.
	OriginalTaskID string
	NetworkID      string
}

type resolver interface {
	ResolveMember(context.Context, network.Key, c.Operation, c.Receipt) (cloud.Member, c.Reason)
}

// Controller is scoped to one operator-provisioned mTLS listener endpoint
// and the original cluster client. Never source these from a tenant request.
type Controller struct {
	Authority Authority
	// Created reads the current protected create binding and observation without
	// caching. It is mandatory for every attachment, including replay.
	Created            func(context.Context, c.Binding) (Creation, error)
	Origin             string
	Listener, Original Credentials
}

type session struct {
	Controller
	pin      Delegation
	creation *Creation
	plan     *approval.Plan
	ref      approval.Target
}

func (s session) authorized(ctx context.Context) bool {
	d := s.pin
	if s.Authority == nil || s.ref.UID == "" || d.Binding.RequestUID != s.ref.UID ||
		d.Binding.InfrastructureUID == "" || d.Binding.ClusterUID == "" ||
		d.ReservationRevision == "" || d.AccountUUID == "" {
		return false
	}
	if s.creation != nil {
		current, err := s.Created(ctx, d.Grant.Plan.New.Binding)
		if err != nil || current != *s.creation {
			return false
		}
	}
	var l lease.Lease
	var err error
	if d.Retiring {
		if s.plan != nil || d.Grant.Plan.New != (cloud.Member{}) || d.Grant.Plan.Old == (cloud.Member{}) {
			return false
		}
		l, err = s.Authority.Retiring(ctx, s.ref)
	} else {
		if s.plan == nil || s.plan.Target != s.ref {
			return false
		}
		l, err = s.Authority.Current(ctx, s.plan)
	}
	return err == nil && ctx.Err() == nil && l.Namespace == s.ref.Key.Namespace && l.Name == s.ref.Key.Name &&
		l.Binding == d.Binding && l.AccountUUID == d.AccountUUID && l.ReservationRevision == d.ReservationRevision &&
		l.Target() == d.Grant.Target && l.Port == 6443 && d.Grant.DelegateMembers &&
		time.Now().Before(d.Grant.ValidUntil)
}

// Reconcile runs within the authenticated Compute loan. Every call starts
// with a fresh read. Even an acknowledged change returns done=false.
func (ctl Controller) Reconcile(ctx context.Context, api c.Compute, p *approval.Plan, d Delegation) (bool, c.Reason) {
	if p == nil || d.Retiring {
		return false, c.PermissionDenied
	}
	return (session{Controller: ctl, pin: d, plan: p, ref: p.Target}).advance(ctx, api)
}

// Retire never releases the lease or the frontend. A separate publisher
// fence and the original request finalizer are required by lease.Release.
func (ctl Controller) Retire(ctx context.Context, api c.Compute, ref approval.Target, d Delegation) (bool, c.Reason) {
	if !d.Retiring {
		return false, c.PermissionDenied
	}
	return (session{Controller: ctl, pin: d, ref: ref}).advance(ctx, api)
}

func (s session) advance(ctx context.Context, api c.Compute) (bool, c.Reason) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	g := s.pin.Grant
	if api == nil || !s.Listener.Valid() || !s.authorized(ctx) || (g.Plan.New != (cloud.Member{}) && !s.Original.Valid()) {
		return false, c.PermissionDenied
	}
	if g.Plan.New != (cloud.Member{}) {
		if r := s.discover(ctx, api); r != c.NoFailure {
			return false, r
		}
	}
	newEndpoint, health := zstack.NewEndpoint, zstack.HTTPSHealth
	if g.Target.Key.Scope.Platform == c.ZSvirt {
		newEndpoint, health = zsvirt.NewEndpoint, zsvirt.HTTPSHealth
	}
	ctl := cloud.Controls{Client: s, Resolve: s.resolve, Healthy: health(s.Original.Roots, s.Original.Certificate)}
	done, r := newEndpoint(api, ctl).Reconcile(ctx, g.Target, g.Plan)
	if done && !s.authorized(ctx) {
		return false, c.PermissionDenied
	}
	return done, r
}

// Pin the original create through each listener exchange. The independent
// site grant is an upper bound, never a source of VM addresses.
func (s *session) discover(ctx context.Context, api c.Compute) c.Reason {
	live, ok := api.(resolver)
	if !ok || s.Created == nil {
		return c.PermissionDenied
	}
	g := s.pin.Grant
	k, b := g.Target.Key, g.Plan.New.Binding
	record, err := s.Created(ctx, b)
	if err != nil || record.Operation.Binding != b || record.Operation.Check(k.Scope, c.Create) != c.NoFailure ||
		b.ClusterUID != k.ClusterUID || record.NetworkID != k.NetworkID || record.Receipt.Outcome() != c.Completed ||
		record.Receipt.TaskID() != record.OriginalTaskID {
		return c.PermissionDenied
	}
	m, r := live.ResolveMember(ctx, k, record.Operation, record.Receipt)
	if r != c.NoFailure {
		return r
	}
	if m != g.Plan.New {
		return c.Conflict
	}
	s.creation = &record
	if !s.authorized(ctx) {
		return c.PermissionDenied
	}
	return c.NoFailure
}
