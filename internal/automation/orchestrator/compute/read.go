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

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/frontend"
	g "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/hostverify"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/nodeverify"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/retirement"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

// readOnly cannot obtain a write permit, including for a withdrawn publication.
func (r Router) readOnly(b lease.Binding, account string, d vm.Delivery, current func(context.Context) bool) (*session, error) {
	scope := d.Create.Binding.Scope
	if b.RequestUID == "" || b.ClusterUID == "" || b.InfrastructureUID == "" || d.Create.Binding.ClusterUID != string(b.ClusterUID) || d.Create.Check(scope, c.Create) != c.NoFailure || d.NetworkID == "" || d.ImageID == "" || account == "" {
		return nil, g.ErrDenied
	}
	path := reg.Route{RequestUID: string(b.RequestUID), ClusterUID: string(b.ClusterUID), InfrastructureUID: string(b.InfrastructureUID), Scope: scope, ImageID: d.ImageID, NetworkID: d.NetworkID, Account: account}
	var record vm.CreateRecord
	record.Intent.Operation = d.Create
	record.State = vm.Claimed
	record.Delivery = d.Version
	return r.open(path, record, func(ctx context.Context, a g.Action) bool { return a == g.ReadOriginal && current(ctx) })
}

// Observer creates a dedicated, read-only pool for nodeverify.Session. Its
// authorization hook is the one used for the original BindingStore, never
// the platform login resolver. The observer closes this pool on return.
func (r Router) Observer(ctx context.Context, grant nodeverify.Grant, b lease.Binding, authorize identity.Authorize) (*identity.Pool, error) {
	subject := grant.Target.Subject
	d := subject.Delivery
	if ctx.Err() != nil || grant.Operation != d.Create || grant.Access != "Gateway" || !grant.FullRead || !d.Version.Valid() || !hostverify.Completed(grant.Operation, grant.Receipt) || grant.Receipt.TaskID() != grant.OriginalTaskID || !time.Now().Before(grant.ValidUntil) {
		return nil, g.ErrDenied
	}
	route := func(ctx context.Context, req identity.Request, dispatch func(context.Context, c.Compute)) error {
		if req.Bound == nil || *req.Bound != d.Create.Binding.Scope || req.ConnectionSecret.Name != grant.ConnectionSecret || req.NetworkID != d.NetworkID || dispatch == nil {
			return identity.ErrAccessDenied
		}
		current := func(ctx context.Context) bool {
			live, err := authorize(ctx, req)
			return err == nil && live.Scope == d.Create.Binding.Scope && live.Credential == req.ConnectionSecret && time.Now().Before(grant.ValidUntil)
		}
		s, err := r.readOnly(b, subject.Account, d, current)
		if err != nil {
			return identity.ErrAccessDenied
		}
		s.observerTag = subject.TagUUID
		dispatch(ctx, s)
		return nil
	}
	return identity.NewRoutedPool(authorize, route, nil, 20*time.Second)
}

type read func(context.Context, g.Command) (g.Result, error)

func (f read) Execute(ctx context.Context, q g.Command) (g.Result, error) { return f(ctx, q) }

// Confirm is for the independent, post-deletion original-operation read.
// The projected permit must still be live after provisioning is withdrawn.
func (r Router) Confirm(ctx context.Context, b lease.Binding, account, networkID string, o retirement.Original, claim vm.RetireClaim) (c.RecycleTarget, error) {
	d := vm.Delivery{Create: o.Create, ImageID: o.ImageID, NetworkID: networkID}
	s, err := r.readOnly(b, account, d, func(ctx context.Context) bool { return ctx.Err() == nil })
	if err != nil {
		return c.RecycleTarget{}, err
	}
	return retirement.Confirm(ctx, read(s.execute), func(v g.Result) *c.RecycleTarget { return v.Recycle }, b, o, claim)
}

type creation func(context.Context, c.Binding) (frontend.Creation, error)

type listener struct {
	router  Router
	d       frontend.Delegation
	image   string
	created creation
}

// Frontend lends only the inventory methods needed by the listener. A
// replacement needs separate, exact read permissions for both originals.
func (r Router) Frontend(d frontend.Delegation, imageID string, created func(context.Context, c.Binding) (frontend.Creation, error)) (c.Compute, error) {
	p := d.Grant.Plan
	if created == nil || imageID == "" || !d.Grant.DelegateMembers || !time.Now().Before(d.Grant.ValidUntil) || p.Old == (cloud.Member{}) && p.New == (cloud.Member{}) || d.Retiring && p.New != (cloud.Member{}) {
		return nil, g.ErrDenied
	}
	return listener{router: r, d: d, image: imageID, created: created}, nil
}

func (l listener) inventory(ctx context.Context, k network.Key, m cloud.Member, old bool) (g.Inventory, c.Reason) {
	item, err := l.created(ctx, m.Binding)
	if err != nil || m == (cloud.Member{}) || k != l.d.Grant.Target.Key || k.Scope != m.Binding.Scope || k.ClusterUID != m.Binding.ClusterUID || item.NetworkID != k.NetworkID || item.Operation.Binding != m.Binding || !hostverify.Completed(item.Operation, item.Receipt) || item.OriginalTaskID != item.Receipt.TaskID() {
		return g.Inventory{}, c.PermissionDenied
	}
	current := func(ctx context.Context) bool {
		next, e := l.created(ctx, m.Binding)
		return e == nil && next == item && time.Now().Before(l.d.Grant.ValidUntil)
	}
	s, err := l.router.readOnly(l.d.Binding, l.d.AccountUUID, vm.Delivery{Create: item.Operation, ImageID: l.image, NetworkID: k.NetworkID}, current)
	if err != nil {
		return g.Inventory{}, c.PermissionDenied
	}
	q := g.Command{Target: g.Target{RequestUID: string(l.d.Binding.RequestUID), InfrastructureUID: string(l.d.Binding.InfrastructureUID), Create: item.Operation, Action: g.ReadOriginal, ReadOf: g.ResolveMember, TaskID: item.OriginalTaskID, OperationID: item.Operation.ID}, Member: &g.MemberQuery{Outcome: item.Receipt.Outcome()}}
	if old {
		q.Member.Old = m
	}
	result, err := s.execute(ctx, q)
	v := result.Inventory
	if err != nil || v == nil || v.Member != m || !v.Network.SupportsMember(k, m) || !current(ctx) {
		return g.Inventory{}, c.InvalidResponse
	}
	return *v, c.NoFailure
}

func (l listener) ResolveMember(ctx context.Context, k network.Key, op c.Operation, receipt c.Receipt) (cloud.Member, c.Reason) {
	plan := l.d.Grant.Plan
	item, e := l.created(ctx, op.Binding)
	if e != nil || item.Operation != op || item.Receipt != receipt || op.Binding != plan.New.Binding {
		return cloud.Member{}, c.PermissionDenied
	}
	v, reason := l.inventory(ctx, k, plan.New, false)
	return v.Member, reason
}

func (l listener) Network(ctx context.Context, k network.Key) (cloud.EndpointNetwork, c.Reason) {
	p := l.d.Grant.Plan
	m := p.New
	if m == (cloud.Member{}) {
		m = p.Old
	}
	v, reason := l.inventory(ctx, k, m, m == p.Old)
	return v.Network, reason
}

func (l listener) VerifyMember(ctx context.Context, k network.Key, m cloud.Member, running bool) c.Reason {
	p := l.d.Grant.Plan
	if (running && m != p.New) || (!running && m != p.Old) {
		return c.PermissionDenied
	}
	_, reason := l.inventory(ctx, k, m, !running)
	return reason
}

// The listener has no general compute permissions.
func (listener) LookupVM(context.Context, c.Binding) ([]c.Instance, c.Reason) {
	return nil, c.PermissionDenied
}
func (listener) QueryTask(context.Context, c.Operation, string) c.Receipt {
	return c.Unconfirmed("", g.ErrDenied)
}
func (listener) Capabilities(context.Context, c.Scope, string) (c.Capabilities, c.Reason) {
	return c.Capabilities{}, c.PermissionDenied
}
func (listener) CreateVM(context.Context, c.CreateRequest) c.Receipt {
	return c.NewReceipt(c.Rejected, "", c.PermissionDenied)
}

// Discover asks the Gateway to verify a running original before there is any
// listener delegation. The Gateway, not this caller, publishes NIC evidence.
func (r Router) Discover(ctx context.Context, b lease.Binding, e g.Evidence) error {
	d := vm.Delivery{Create: e.Create, ImageID: e.ImageID, NetworkID: e.NetworkID}
	s, err := r.readOnly(b, e.Site.AccountUUID, d, func(ctx context.Context) bool { return ctx.Err() == nil })
	if err != nil || e.RequestUID != string(b.RequestUID) || e.InfrastructureUID != string(b.InfrastructureUID) || e.Outcome != c.Completed {
		return g.ErrDenied
	}
	t := g.Target{RequestUID: e.RequestUID, InfrastructureUID: e.InfrastructureUID, Create: e.Create, Action: g.ReadOriginal, ReadOf: g.ResolveMember, TaskID: e.TaskID, OperationID: e.Create.ID}
	out, err := s.execute(ctx, g.Command{Target: t, Member: &g.MemberQuery{Outcome: e.Outcome}})
	if err != nil || out.Inventory == nil || out.Inventory.Member.Binding != e.Create.Binding {
		return g.ErrDenied
	}
	return nil
}

// Maintenance can use only explicitly delegated maintenance actions and
// their scoped readbacks. The caller rechecks its own fresh approval, stage,
// original tag and power IDs before each Gateway transition.
func (r Router) Maintenance(b lease.Binding, account string, d vm.Delivery, verify func(context.Context, g.Target) bool) (*g.Client, error) {
	if verify == nil || !d.Version.Valid() {
		return nil, g.ErrDenied
	}
	loan, err := r.readOnly(b, account, d, func(ctx context.Context) bool { return ctx.Err() == nil })
	if err != nil {
		return nil, g.ErrDenied
	}
	site, err := r.site(loan.route)
	if err != nil {
		return nil, g.ErrDenied
	}
	loan.verify = func(ctx context.Context, a g.Action) bool {
		return ctx.Err() == nil && (a == g.RemoveTag || a == g.StartVM || a == g.StopVM || a == g.ReadOriginal)
	}
	return g.New(site.Site, site.Service, site.Journal, func(ctx context.Context, t g.Target) (g.Authorization, error) {
		if t.Action == g.ReadOriginal && (t.TaskID != "" || t.ReadOf == g.RetireVM || t.ReadOf == g.ResolveMember) {
			return g.Authorization{}, g.ErrDenied
		}
		p, e := loan.selectPermit(ctx, t)
		if e != nil || p.Target != t || !verify(ctx, t) {
			return g.Authorization{}, g.ErrDenied
		}
		return p.Authorization, nil
	})
}

// Lookup re-reads one protected original under a separately live read permit.
func (r Router) Lookup(ctx context.Context, b lease.Binding, e g.Evidence) (c.Instance, error) {
	s, err := r.readOnly(b, e.Site.AccountUUID, vm.Delivery{Create: e.Create, ImageID: e.ImageID, NetworkID: e.NetworkID}, func(ctx context.Context) bool { return ctx.Err() == nil })
	if err != nil || e.Site.Scope != e.Create.Binding.Scope || e.RequestUID != string(b.RequestUID) || e.InfrastructureUID != string(b.InfrastructureUID) {
		return c.Instance{}, g.ErrDenied
	}
	rows, reason := s.lookup(ctx)
	if reason != c.NoFailure || len(rows) != 1 {
		return c.Instance{}, g.ErrUncertain
	}
	return rows[0], nil
}

// Catalog runs before registration. Only the approved request UID may
// borrow this read. The caller sends no URL or platform credentials.
func (r Router) Catalog(ctx context.Context, ref approval.Target, q cloud.CatalogQuery) error {
	if ref.UID == "" || ref.Key.Name == "" || ref.Key.Namespace != q.Scope.Namespace || q.AccountUUID == "" || q.ImageID == "" || q.NetworkID == "" {
		return g.ErrDenied
	}
	path := reg.Route{RequestUID: string(ref.UID), Scope: q.Scope, ImageID: q.ImageID, NetworkID: q.NetworkID, Account: q.AccountUUID}
	s, err := r.open(path, vm.CreateRecord{}, func(ctx context.Context, a g.Action) bool { return ctx.Err() == nil && a == g.ResolveCatalog })
	if err != nil {
		return g.ErrDenied
	}
	out, err := s.perform(ctx, g.Target{Action: g.ResolveCatalog})
	if err != nil || out != (g.Result{Outcome: c.Completed, CatalogSHA256: g.CatalogDigest(q)}) {
		return g.ErrDenied
	}
	return nil
}

// Inventory obtains a current, owner-verified VM and dedicated disk in one
// read. A missing VM is never a released disk.
func (r Router) Inventory(ctx context.Context, b lease.Binding, e g.Evidence) (c.RecycleTarget, error) {
	s, err := r.readOnly(b, e.Site.AccountUUID, vm.Delivery{Create: e.Create, ImageID: e.ImageID, NetworkID: e.NetworkID}, func(ctx context.Context) bool { return ctx.Err() == nil })
	if err != nil || e.Site.Scope != e.Create.Binding.Scope || e.RequestUID != string(b.RequestUID) || e.InfrastructureUID != string(b.InfrastructureUID) || e.RootUUID == "" {
		return c.RecycleTarget{}, g.ErrDenied
	}
	v, reason := s.InspectRetirement(ctx, e.Create.Binding)
	if reason != c.NoFailure || v.RootVolumeUUID != e.RootUUID {
		return c.RecycleTarget{}, g.ErrUncertain
	}
	return v, nil
}

// RecoverCreation polls the exact job or the protected Cloud original. The
// caller must re-read the Gateway ledger, never infer success from this call.
func (r Router) RecoverCreation(ctx context.Context, b lease.Binding, e g.Evidence) error {
	if e.RequestUID != string(b.RequestUID) || e.InfrastructureUID != string(b.InfrastructureUID) || e.Site.Scope != e.Create.Binding.Scope {
		return g.ErrDenied
	}
	if e.Site.Scope.Platform == c.Cloud {
		_, err := r.Lookup(ctx, b, e)
		return err
	}
	s, err := r.readOnly(b, e.Site.AccountUUID, vm.Delivery{Create: e.Create, ImageID: e.ImageID, NetworkID: e.NetworkID}, func(ctx context.Context) bool { return ctx.Err() == nil })
	if err != nil || e.TaskID == "" || e.TaskID != e.Create.ID {
		return g.ErrDenied
	}
	v := s.QueryTask(ctx, e.Create, e.TaskID)
	if !hostverify.Completed(e.Create, v) {
		return g.ErrUncertain
	}
	return nil
}
