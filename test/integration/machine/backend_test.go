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

package machine_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	core "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

const (
	networkID = "private"
	imageID   = "node-image"
	nodeIP    = "192.0.2.15"
	rootID    = "dedicated-root"
)

// The pool is shared, but inventory and the request ledger outlive sessions.
// No mock owns the journal, changes status, or chooses a reconciliation step.
type ledger struct {
	opens, revokes, checks, polls, lookups, inspections, creates, destroys int
}

type backend struct {
	node       *core.Node
	t          *testing.T
	reg        identity.Registration
	key        client.ObjectKey
	api        client.Client
	generation string
	op         c.Operation
	resources  map[string]c.RecycleTarget
	counts     ledger

	lost, expired, processing, denied, conflict bool
}

func (b *backend) credential() string { return b.reg.Scope.Namespace + "-" + b.generation }

func (l *lab) open(_ context.Context, reg identity.Registration,
	_ *http.Client, creds identity.Credentials,
) (identity.Session, error) {
	b := l.projects[reg.Scope.Namespace]
	if b == nil || b.reg != reg || string(creds.Bytes()) != b.credential() {
		l.t.Fatal("login outside the selected registration or stale credentials")
	}
	if b.counts.opens != b.counts.revokes {
		l.t.Fatal("opened replacement before revoking old session")
	}
	b.counts.opens++
	return &session{backend: b, version: b.generation}, nil
}

type session struct {
	*backend
	version string
	closed  bool
}

func (s *session) Revoke(context.Context) error {
	if s.closed {
		s.t.Fatal("session revoked twice")
	}
	s.counts.revokes++
	s.closed = true
	return nil
}

func (s *session) check(scope c.Scope) {
	s.t.Helper()
	if s.closed || s.version != s.generation || s.reg.Scope != scope {
		s.t.Fatal("session escaped its scope or lifetime")
	}
}

func (s *session) Capabilities(_ context.Context, scope c.Scope, network string) (c.Capabilities, c.Reason) {
	s.check(scope)
	s.counts.checks++
	if network != networkID {
		s.t.Fatal("foreign network")
	}
	if s.denied {
		return c.Capabilities{}, c.PermissionDenied
	}
	caps := c.Capabilities{Scope: s.reg.Scope, NetworkID: networkID, Network: c.Allowed,
		BootstrapDelivery: c.Allowed, MaxBootstrapBytes: 4096, TaskQuery: c.Denied,
		Permissions: map[c.Permission]c.Decision{
			c.ScopeRead: c.Allowed, c.CatalogUse: c.Allowed, c.BootstrapDeliver: c.Allowed,
			c.VMCreate: c.Allowed, c.OperationRead: c.Allowed, c.VMRetire: c.Allowed,
		}}
	if scope.Platform == c.ZSvirt {
		caps.TaskQuery = c.Allowed
	}
	return caps, c.NoFailure
}

func (s *session) QueryTask(_ context.Context, op c.Operation, id string) c.Receipt {
	s.check(op.Binding.Scope)
	s.counts.polls++
	if s.reg.Scope.Platform != c.ZSvirt || op != s.op || id != op.ID {
		s.t.Fatal("unexpected detached job lookup")
	}
	switch {
	case s.expired:
		return c.NewReceipt(c.Unknown, id, c.NotFound)
	case s.processing:
		return c.NewReceipt(c.Accepted, id, c.NoFailure)
	default:
		return c.NewReceipt(c.Completed, id, c.NoFailure)
	}
}

func (s *session) LookupVM(_ context.Context, b c.Binding) ([]c.Instance, c.Reason) {
	s.check(b.Scope)
	s.counts.lookups++
	if b != s.op.Binding {
		s.t.Fatal("lookup outside durable binding")
	}
	row, ok := s.resources[b.VMUUID]
	if !ok {
		return nil, c.NotFound
	}
	return []c.Instance{{Binding: row.Binding, Protected: !s.conflict, State: row.State,
		Addresses: []string{nodeIP}}}, c.NoFailure
}

func (s *session) writeReceipt(job string) c.Receipt {
	if s.lost {
		return c.NewReceipt(c.Unknown, "", c.TransportFailure)
	}
	if s.reg.Scope.Platform == c.ZSvirt {
		return c.NewReceipt(c.Accepted, job, c.NoFailure)
	}
	return c.NewReceipt(c.Completed, "", c.NoFailure)
}

func (s *session) CreateVM(ctx context.Context, r c.CreateRequest) c.Receipt {
	s.check(r.Operation.Binding.Scope)
	s.counts.creates++
	obj := new(infra.ZStackMachine)
	must(s.t, s.api.Get(ctx, s.key, obj))
	record := readCreate(s.t, obj)
	b := s.op.Binding
	if record.State != vm.Claimed || record.Intent.Operation != s.op || r.Operation != s.op ||
		r.NetworkID != networkID || r.ImageID != imageID || r.FixedIP != "" ||
		string(r.Bootstrap.Bytes()) != "probe-"+b.MachineUID || s.counts.creates != 1 {
		s.t.Fatal("unclaimed, foreign or duplicate create")
	}
	if _, exists := s.resources[b.VMUUID]; exists {
		s.t.Fatal("VM overwrite")
	}
	s.resources[b.VMUUID] = c.RecycleTarget{Binding: b, ImageID: imageID, RootVolumeUUID: rootID, State: c.Present}
	return s.writeReceipt(s.op.ID)
}

func (s *session) InspectRetirement(_ context.Context, b c.Binding) (c.RecycleTarget, c.Reason) {
	s.check(b.Scope)
	s.counts.inspections++
	if b != s.op.Binding {
		s.t.Fatal("foreign retirement inspection")
	}
	if s.conflict {
		return c.RecycleTarget{}, c.Conflict
	}
	target, ok := s.resources[b.VMUUID]
	if !ok {
		return c.RecycleTarget{}, c.NotFound
	}
	return target, c.NoFailure
}

func (s *session) RetireVM(ctx context.Context, op c.Operation) c.Receipt {
	s.check(op.Binding.Scope)
	if op != vm.RetireOperation(s.op) || vm.ClaimRetirement(ctx, op) != c.Allowed {
		s.t.Fatal("unclaimed or foreign destruction")
	}
	obj := new(infra.ZStackMachine)
	must(s.t, s.api.Get(ctx, s.key, obj))
	var claim vm.RetireClaim
	must(s.t, json.Unmarshal([]byte(obj.Annotations[infra.RetireClaimAnnotation]), &claim))
	if claim.Operation != op || claim.RootVolumeUUID != rootID || s.counts.destroys != 0 {
		s.t.Fatal("unsafe destruction")
	}
	s.counts.destroys++
	// Independent inventory convergence is driven by the test, never by the receipt.
	return s.writeReceipt("0123456789abcdef0123456789abcdef")
}
