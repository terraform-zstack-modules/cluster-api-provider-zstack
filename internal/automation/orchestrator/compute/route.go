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

// Package compute routes registered machines to a restricted Gateway. The
// manager holds the client certificate, never a platform session or password.
package compute

import (
	"context"
	"time"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	g "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
)

type Site struct {
	Site                   g.Site
	Service                g.Service
	Journal                g.Journal
	Policy                 client.ObjectKey
	PolicyUID, EvidenceUID types.UID
	Binding                webhook.SiteBinding
}

type Router struct {
	Store reg.Store
	Sites []Site
}

func (r Router) site(route reg.Route) (Site, error) {
	var selected Site
	for _, s := range r.Sites {
		if s.Site.Scope != route.Scope || s.Site.AccountUUID != route.Account {
			continue
		}
		if selected.PolicyUID != "" || s.PolicyUID == "" || s.Policy.Namespace == route.Scope.Namespace || s.Binding.ConnectionID != route.Scope.ConnectionID {
			return Site{}, identity.ErrAccessDenied
		}
		selected = s
	}
	if selected.PolicyUID == "" {
		return Site{}, identity.ErrAccessDenied
	}
	return selected, nil
}

// Sessions returns the sole pool used for cluster, machine and cleanup calls.
// A legacy loan goes through Store.directLogin again. A failed Gateway loan
// never opens another session, even if a tenant creates a matching Secret.
func (r Router) Sessions() (*identity.Pool, error) {
	legacy, err := r.Store.Sessions()
	if err != nil {
		return nil, err
	}
	route := func(ctx context.Context, req identity.Request, dispatch func(context.Context, c.Compute)) error {
		path, err := r.Store.ComputeRoute(ctx, req)
		if err != nil {
			return identity.ErrAccessDenied
		}
		if path == (reg.Route{}) {
			return legacy.WithSession(ctx, req, dispatch)
		}
		loan, err := r.loan(ctx, req, path)
		if err != nil {
			return identity.ErrAccessDenied
		}
		return loan.lend(ctx, dispatch)
	}
	return identity.NewRoutedPool(r.Store.Authorize, route, legacy.Close, time.Minute)
}

func (r Router) claim(ctx context.Context, path reg.Route, req identity.Request) (vm.CreateRecord, error) {
	if path.Machine == (identity.BindingTarget{}) {
		return vm.CreateRecord{}, nil
	}
	store := identity.BindingStore{Reader: r.Store.Reader, Authorize: r.Store.Authorize}
	op, err := store.Read(ctx, path.Machine)
	var z infra.ZStackMachine
	if err != nil || op.Binding.ClusterUID != path.ClusterUID || op.Binding.Scope != path.Scope || r.Store.Reader.Get(ctx, path.Machine.Key, &z) != nil || z.UID != path.Machine.InfrastructureUID {
		return vm.CreateRecord{}, identity.ErrAccessDenied
	}
	record, err := vm.ReadCreateRecord(&z)
	if err != nil || record.Intent.Operation != op || record.Parameters != z.Spec.MachineParameters || record.Parameters.NetworkID != path.NetworkID || record.Parameters.ImageID != path.ImageID || record.ConnectionSecret != req.ConnectionSecret.Name {
		return vm.CreateRecord{}, identity.ErrAccessDenied
	}
	return record, nil
}

func (r Router) loan(ctx context.Context, req identity.Request, path reg.Route) (*session, error) {
	record, err := r.claim(ctx, path, req)
	if err != nil {
		return nil, err
	}
	verify := func(ctx context.Context, action g.Action) bool {
		now, err := r.Store.ComputeRoute(ctx, req)
		if err != nil || now != path {
			return false
		}
		live, err := r.claim(ctx, path, req)
		if action == g.RetireVM {
			live.Revision = record.Revision
		}
		if err != nil || live != record {
			return false
		}
		b := record.Intent.Operation.Binding
		switch action {
		case g.CreateVM:
			return r.Store.AuthorizeCreate(ctx, b) == c.Allowed && (record.State == vm.Prepared || record.State == vm.Rejected || record.State == vm.Claimed && record.Delivery.Valid())
		case g.RetireVM:
			return record.State == vm.Claimed && r.Store.AuthorizeRetirement(ctx, b) == c.Allowed
		case g.RemoveTag:
			return record.State == vm.Claimed
		default:
			return action == g.ReadOriginal || action == g.ResolveCatalog
		}
	}
	return r.open(path, record, verify)
}

type session struct {
	observerTag string
	route       reg.Route
	record      vm.CreateRecord
	evidence    func(context.Context) ([]g.Evidence, error)
	permits     func(context.Context) ([]g.Permit, error)
	execute     func(context.Context, g.Command) (g.Result, error)
	verify      func(context.Context, g.Action) bool
}

func (r Router) open(path reg.Route, record vm.CreateRecord, verify func(context.Context, g.Action) bool) (*session, error) {
	s, err := r.site(path)
	if err != nil {
		return nil, err
	}
	loan := &session{route: path, record: record, verify: verify}
	loan.evidence = func(ctx context.Context) ([]g.Evidence, error) {
		return g.ReadEvidence(ctx, r.Store.Reader, client.ObjectKey{Namespace: s.Policy.Namespace, Name: g.EvidenceName}, s.EvidenceUID)
	}
	loan.permits = func(ctx context.Context) ([]g.Permit, error) {
		items, e := g.ReadPermits(ctx, r.Store.Reader, s.Policy, s.PolicyUID)
		if e != nil {
			return nil, g.ErrDenied
		}
		for _, v := range items {
			if v.Target.RequestUID == path.RequestUID && (v.Site != s.Site || v.Binding != s.Binding || v.ImageID != path.ImageID || v.NetworkID != path.NetworkID) {
				return nil, g.ErrDenied
			}
		}
		return items, nil
	}
	cl, err := g.New(s.Site, s.Service, s.Journal, func(ctx context.Context, t g.Target) (g.Authorization, error) {
		p, e := loan.selectPermit(ctx, t)
		if e != nil || p.Target != t || p.Site != s.Site || p.Binding != s.Binding || p.NetworkID != path.NetworkID || p.ImageID != path.ImageID {
			return g.Authorization{}, g.ErrDenied
		}
		return p.Authorization, nil
	})
	if err != nil {
		return nil, identity.ErrAccessDenied
	}
	loan.execute = cl.Execute
	return loan, nil
}

// Only the authority can supply a root, cleanup correlation ID or tag. Never
// pick the first entry or a different action when the projection is ambiguous.
func (s *session) selectPermit(ctx context.Context, want g.Target) (g.Permit, error) {
	if ctx.Err() != nil || !s.verify(ctx, want.Action) {
		return g.Permit{}, g.ErrDenied
	}
	permits, err := s.permits(ctx)
	if err != nil {
		return g.Permit{}, g.ErrDenied
	}
	var selected g.Permit
	for _, p := range permits {
		t := p.Target
		if t.RequestUID != s.route.RequestUID || t.Action != want.Action || t.ReadOf != want.ReadOf || t.TaskID != want.TaskID {
			continue
		}
		if t.Action != g.ResolveCatalog && (t.InfrastructureUID != s.route.InfrastructureUID || t.Create != s.record.Intent.Operation) {
			continue
		}
		if selected != (g.Permit{}) {
			return g.Permit{}, g.ErrDenied
		}
		selected = p
	}
	if selected == (g.Permit{}) || selected.Capabilities != c.Allowed || !time.Now().Before(selected.ValidUntil) {
		return g.Permit{}, g.ErrDenied
	}
	return selected, nil
}
