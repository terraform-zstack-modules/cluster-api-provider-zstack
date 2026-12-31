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

package nodeverify

import (
	"context"

	"sigs.k8s.io/controller-runtime/pkg/client"

	a "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/zstack"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/zsvirt"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

type platformReader interface {
	lookup(context.Context, Grant) (c.Instance, error)
	inspect(context.Context, Grant, Observation) (vm.CopyState, error)
}

type livePlatform struct{ pool *identity.Pool }

func (p livePlatform) lookup(ctx context.Context, g Grant) (c.Instance, error) {
	var result c.Instance
	if p.pool == nil {
		return result, a.ErrPlatform
	}
	b := g.Operation.Binding
	scope := b.Scope
	req := identity.Request{Namespace: scope.Namespace, Platform: scope.Platform, Project: scope.Project,
		NetworkID: g.Target.Subject.Delivery.NetworkID, ConnectionSecret: client.ObjectKey{Namespace: scope.Namespace, Name: g.ConnectionSecret}, Bound: &scope}
	err := p.pool.WithSession(ctx, req, func(ctx context.Context, compute c.Compute) {
		rows, reason := compute.LookupVM(ctx, b)
		if reason == c.NoFailure && len(rows) == 1 {
			result = rows[0]
		}
	})
	if err != nil || result.Binding != b {
		return c.Instance{}, a.ErrPlatform
	}
	return result, nil
}

type guestRead struct{ observation vm.CleanupEvidence }

func (r guestRead) Read(_ context.Context, d vm.Delivery) (vm.CleanupEvidence, error) {
	if d != r.observation.Delivery {
		return vm.CleanupEvidence{}, a.ErrBinding
	}
	return r.observation, nil
}
func (guestRead) Isolate(context.Context, vm.Delivery) error { return a.ErrGrant }

// Reuse the original account, owner, image/network and tag visibility
// checks. This adapter never exposes Remove or Isolate to the caller.
func (p livePlatform) inspect(ctx context.Context, g Grant, o Observation) (vm.CopyState, error) {
	s := g.Target.Subject
	outcome, ok := map[string]vm.BootstrapOutcome{wire.Pending: vm.BootstrapPending, wire.Consumed: vm.BootstrapConsumed, wire.Failed: vm.BootstrapFailed, wire.Expired: vm.BootstrapCredentialExpired}[o.Outcome]
	if !ok {
		return vm.CopyUnknown, a.ErrGuest
	}
	controls := zstack.CleanupControls{
		Guest: guestRead{vm.CleanupEvidence{Delivery: s.Delivery, Protected: true, Outcome: outcome, NodeUID: s.NodeUID, Guest: o.Guest}},
		Resolve: func(_ context.Context, d vm.Delivery) (zstack.CleanupGrant, error) {
			if d != s.Delivery {
				return zstack.CleanupGrant{}, a.ErrBinding
			}
			return zstack.CleanupGrant{Delivery: d, Account: s.Account, ConnectionSecret: g.ConnectionSecret, TagUUID: s.TagUUID, Access: g.Access, ValidUntil: g.ValidUntil, NodeUID: s.NodeUID, FullRead: g.FullRead}, nil
		}}
	var ch vm.CleanupChannel
	switch g.Operation.Binding.Scope.Platform {
	case c.Cloud:
		ch = zstack.NewCleanup(p.pool, controls)
	case c.ZSvirt:
		ch = zsvirt.NewCleanup(p.pool, controls)
	default:
		return vm.CopyUnknown, a.ErrPlatform
	}
	e, err := ch.Inspect(ctx, s.Delivery)
	if err != nil {
		return vm.CopyUnknown, a.ErrPlatform
	}
	return e.Platform, nil
}
