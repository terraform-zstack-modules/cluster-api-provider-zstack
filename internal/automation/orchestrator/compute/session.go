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

package compute

import (
	"context"
	"time"

	g "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

var _ c.Recycler = (*session)(nil)

func (s *session) lend(ctx context.Context, dispatch func(context.Context, c.Compute)) error {
	if s.record == (vm.CreateRecord{}) {
		out, err := s.perform(ctx, g.Target{Action: g.ResolveCatalog})
		if err != nil || out.CatalogSHA256 == "" || out != (g.Result{Outcome: c.Completed, CatalogSHA256: out.CatalogSHA256}) {
			return identity.ErrPermissionUnknown
		}
	}
	if dispatch != nil {
		dispatch(ctx, s)
	}
	return nil
}

func (s *session) perform(ctx context.Context, want g.Target) (g.Result, error) {
	p, err := s.selectPermit(ctx, want)
	if err != nil {
		return g.Result{}, g.ErrDenied
	}
	t := p.Target
	if (want.RootUUID != "" && want.RootUUID != t.RootUUID) || (want.TagUUID != "" && want.TagUUID != t.TagUUID) {
		return g.Result{}, g.ErrDenied
	}
	q := g.Command{Target: t}
	if q.Digest() != p.PayloadSHA256 {
		return g.Result{}, g.ErrDenied
	}
	return s.execute(ctx, q)
}

// Capabilities only describes a successful, fresh Gateway loan. WithOperation
// checks all six live platform permissions before serving the original read.
// The action-specific permit is still mandatory for every subsequent call.
func (s *session) Capabilities(ctx context.Context, scope c.Scope, network string) (c.Capabilities, c.Reason) {
	if s.record == (vm.CreateRecord{}) || scope != s.route.Scope || network != s.route.NetworkID || s.route.MaxBootstrapBytes <= 0 {
		return c.Capabilities{}, c.ScopeMismatch
	}
	if s.route.Cancel {
		if _, reason := s.InspectRetirement(ctx, s.record.Intent.Operation.Binding); reason != c.NoFailure {
			return c.Capabilities{}, reason
		}
	} else if _, reason := s.lookup(ctx); reason != c.NoFailure && reason != c.NotFound {
		return c.Capabilities{}, reason
	}
	query := c.Denied
	if scope.Platform == c.ZSvirt {
		query = c.Allowed
	}
	return c.Capabilities{Scope: scope, NetworkID: network, Network: c.Allowed, BootstrapDelivery: c.Allowed, TaskQuery: query, MaxBootstrapBytes: s.route.MaxBootstrapBytes,
		Permissions: map[c.Permission]c.Decision{c.ScopeRead: c.Allowed, c.CatalogUse: c.Allowed, c.BootstrapDeliver: c.Allowed, c.VMCreate: c.Allowed, c.OperationRead: c.Allowed, c.VMRetire: c.Allowed}}, c.NoFailure
}

func (s *session) lookup(ctx context.Context) ([]c.Instance, c.Reason) {
	r, err := s.perform(ctx, g.Target{Action: g.ReadOriginal, ReadOf: g.CreateVM})
	if err != nil {
		return nil, c.PermissionUnknown
	}
	if r == (g.Result{Outcome: c.Unknown, Reason: c.NotFound}) {
		return nil, c.NotFound
	}
	if r.Instance == nil || r != (g.Result{Outcome: c.Completed, Instance: r.Instance}) || r.Instance.Binding != s.record.Intent.Operation.Binding || !r.Instance.Protected {
		return nil, c.InvalidResponse
	}
	return []c.Instance{*r.Instance}, c.NoFailure
}

func (s *session) LookupVM(ctx context.Context, b c.Binding) ([]c.Instance, c.Reason) {
	if b != s.record.Intent.Operation.Binding || b.VMUUID == "" {
		return nil, c.ScopeMismatch
	}
	rows, reason := s.lookup(ctx)
	// A missing claimed VM must never reopen creation or prove retirement.
	if reason == c.NotFound && !s.ready(ctx) {
		return nil, c.InvalidResponse
	}
	return rows, reason
}

// Require the matching live create approval before interpreting an empty
// read as permission to begin the separate create CAS. The Gateway and VM
// service check the complete payload again after the CAS.
func (s *session) ready(ctx context.Context) bool {
	if s.route.Cancel || (s.record.State != vm.Prepared && s.record.State != vm.Rejected) {
		return false
	}
	p, err := s.selectPermit(ctx, g.Target{Action: g.CreateVM})
	return err == nil && p.Target.Create == s.record.Intent.Operation && p.NetworkID == s.route.NetworkID && p.ImageID == s.route.ImageID && p.LogDigest != "" && time.Now().Before(p.LogValidUntil) && p.PayloadSHA256 != ""
}

func receipt(r g.Result, err error) c.Receipt {
	if err != nil || r.Instance != nil || r.Recycle != nil || r.Inventory != nil || r.PlatformCopy != vm.CopyUnknown {
		return c.Unconfirmed("", err)
	}
	return c.NewReceipt(r.Outcome, r.TaskID, r.Reason)
}

func (s *session) QueryTask(ctx context.Context, op c.Operation, id string) c.Receipt {
	original := s.record.Intent.Operation
	read := g.CreateVM
	if op == vm.RetireOperation(original) {
		read = g.RetireVM
	} else if op != original || id != op.ID {
		return c.Unconfirmed("", nil)
	}
	if id == "" || s.route.Scope.Platform != c.ZSvirt {
		return c.Unconfirmed("", nil)
	}
	r, e := s.perform(ctx, g.Target{Action: g.ReadOriginal, ReadOf: read, TaskID: id})
	if r.TaskID != "" && r.TaskID != id {
		return c.Unconfirmed(id, nil)
	}
	return receipt(r, e)
}

func (s *session) CreateVM(ctx context.Context, req c.CreateRequest) c.Receipt {
	deny := c.NewReceipt(c.Rejected, "", c.PermissionDenied)
	if s.route.Cancel || s.record.State != vm.Claimed || req.Operation != s.record.Intent.Operation || req.ImageID != s.route.ImageID || req.NetworkID != s.route.NetworkID || req.FixedIP != "" {
		return deny
	}
	p, e := s.selectPermit(ctx, g.Target{Action: g.CreateVM})
	if e != nil {
		return deny
	}
	q := g.CreateCommand(p.Target, req)
	defer clear(q.Bootstrap)
	if len(q.Bootstrap) > s.route.MaxBootstrapBytes || q.Digest() != p.PayloadSHA256 {
		return deny
	}
	result, err := s.execute(ctx, q)
	// Only the direct pre-claim refusal with confirmed revocation proves
	// non-dispatch. Wrapped errors and conflicting results remain uncertain.
	if err == g.ErrCreateNotDispatched && result == (g.Result{}) {
		return deny
	}
	submitted := receipt(result, err)
	if submitted.Outcome() == c.Accepted && s.route.Scope.Platform == c.Cloud {
		clear(q.Bootstrap)
		s.observePending(ctx, p, submitted.TaskID())
	}
	return submitted
}

// Capabilities checked the VM before submission. While the route remains
// current, give the Gateway one opportunity to capture the new disk and tag
// under a separate read grant. Only the Gateway can advance its evidence.
// This observation can neither change the submission receipt nor retry it.
func (s *session) observePending(ctx context.Context, p g.Permit, task string) {
	if ctx.Err() != nil || s.evidence == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	rows, err := s.evidence(ctx)
	if err != nil {
		return
	}
	for _, row := range rows {
		if row.PendingCreate(p, task) {
			_, _ = s.lookup(ctx)
			return
		}
	}
}

func (s *session) InspectRetirement(ctx context.Context, b c.Binding) (c.RecycleTarget, c.Reason) {
	if b != s.record.Intent.Operation.Binding || b.VMUUID == "" || s.record.State != vm.Claimed {
		return c.RecycleTarget{}, c.ScopeMismatch
	}
	r, err := s.perform(ctx, g.Target{Action: g.ReadOriginal, ReadOf: g.RetireVM})
	v := r.Recycle
	if err != nil || v == nil || r != (g.Result{Outcome: c.Completed, Recycle: v}) || v.Binding != b || v.ImageID != s.route.ImageID || v.RootVolumeUUID == "" || v.RootVolumeUUID == b.VMUUID || (v.State != c.Present && v.State != c.InRecycleBin) {
		return c.RecycleTarget{}, c.InvalidResponse
	}
	if original, ok := ctx.Value(retiringTarget{}).(c.RecycleTarget); ok && *v != original {
		return c.RecycleTarget{}, c.InvalidResponse
	}
	return *v, c.NoFailure
}

// Carry the exact inventory to the final read in vm.ClaimRetirement.
// Never attach this per-operation correlation to a pooled session.
type retiringTarget struct{}

// ClaimRetirement rechecks this exact inventory before the controller persists
// its CAS. The independent Gateway claim still fences the platform mutation.
func (s *session) RetireVM(ctx context.Context, op c.Operation) c.Receipt {
	deny := c.NewReceipt(c.Rejected, "", c.PermissionDenied)
	if !s.route.Cancel || op != vm.RetireOperation(s.record.Intent.Operation) {
		return deny
	}
	v, reason := s.InspectRetirement(ctx, op.Binding)
	if reason != c.NoFailure || v.State != c.Present {
		return deny
	}
	t := g.Target{Action: g.RetireVM, RootUUID: v.RootVolumeUUID}
	p, e := s.selectPermit(ctx, t)
	q := g.Command{Target: p.Target}
	if e != nil || p.Target.RootUUID != v.RootVolumeUUID || p.Target.OperationID != op.ID || q.Digest() != p.PayloadSHA256 {
		return deny
	}
	return receipt(s.execute(context.WithValue(ctx, retiringTarget{}, v), q))
}

func (s *session) BootstrapTag(ctx context.Context, d vm.Delivery, account, tag string, remove bool) (vm.CopyState, error) {
	if (s.observerTag != "" && (s.observerTag != tag || remove)) || s.record.State != vm.Claimed || d.Create != s.record.Intent.Operation || d.NetworkID != s.route.NetworkID || d.ImageID != s.route.ImageID || account != s.route.Account || tag == "" || d.Version != s.record.Delivery || !d.Version.Valid() {
		return vm.CopyUnknown, g.ErrDenied
	}
	t := g.Target{Action: g.ReadOriginal, ReadOf: g.RemoveTag, TagUUID: tag}
	if remove {
		t.Action, t.ReadOf = g.RemoveTag, ""
	}
	r, err := s.perform(ctx, t)
	if err == g.ErrRemovalNotDispatched && r == (g.Result{}) {
		return vm.CopyUnknown, vm.ErrRemovalNotAttempted
	}
	if err != nil {
		return vm.CopyUnknown, g.ErrUncertain
	}
	if remove && r == (g.Result{Outcome: c.Unknown, Reason: c.NotFound}) {
		return vm.CopyUnknown, nil
	}
	if !remove && (r.PlatformCopy == vm.CopyReadable || r.PlatformCopy == vm.CopyUnreadable) && r == (g.Result{Outcome: c.Completed, PlatformCopy: r.PlatformCopy}) {
		return r.PlatformCopy, nil
	}
	return vm.CopyUnknown, g.ErrUncertain
}
