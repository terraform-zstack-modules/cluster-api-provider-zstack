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

// Package runtime binds independently authenticated site clients to the
// request loop. Legacy sites retain the original direct session factory.
package runtime

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"

	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/cni"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	flow "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/compute"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/endpoint"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/guest"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/guest/policy"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/lifecycle"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/readiness"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/controller"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
)

var errInvalid = errors.New("InvalidAutomationProfile")

type Maintenance interface {
	PowerPending(context.Context, approval.Target) (power, checking bool, err error)
	PrepareRecovery(context.Context, *approval.Plan, lease.Lease, reg.History) (bool, error)
	Resume(context.Context, *approval.Plan, lease.Lease, reg.History) (bool, error)
	Confirm(context.Context, registration.CleanupFiles) bool
	PrepareObserver(context.Context, *approval.Plan, lease.Lease, reg.History) error
	Maintain(context.Context, *approval.Plan, lease.Lease, reg.History) (bool, error)
}

type site struct {
	flow.Access
	entry       endpoint.Controller
	maintenance Maintenance
	loadPower   func(context.Context, types.UID) (*approval.Plan, lease.Lease, reg.History, error)
	life        *lifecycle.Controller
}

func (s site) PowerPending(ctx context.Context, ref approval.Target) (power, checking bool, err error) {
	return s.maintenance.PowerPending(ctx, ref)
}

func (s site) PowerBinding(ctx context.Context, ref approval.Target) (flow.Binding, error) {
	p, l, h, err := s.loadPower(ctx, ref.UID)
	return flow.Binding{Plan: p, Lease: l, History: h}, err
}

func (s site) PrepareRecovery(ctx context.Context, b flow.Binding) (bool, error) {
	return s.maintenance.PrepareRecovery(ctx, b.Plan, b.Lease, b.History)
}
func (s site) ResumePower(ctx context.Context, b flow.Binding) (bool, error) {
	return s.maintenance.Resume(ctx, b.Plan, b.Lease, b.History)
}

func (s site) Resume(ctx context.Context, b flow.Binding) (bool, error) {
	if pending, err := s.maintenance.Resume(ctx, b.Plan, b.Lease, b.History); err != nil || pending {
		return pending, err
	}
	return s.life.Shrink(ctx, b.Plan, b.Lease, b.History)
}
func (s site) Attach(ctx context.Context, b flow.Binding) (bool, error) {
	return s.entry.Attach(ctx, b.Plan, b.Lease, b.History)
}
func (s site) PrepareObserver(ctx context.Context, b flow.Binding) error {
	return s.maintenance.PrepareObserver(ctx, b.Plan, b.Lease, b.History)
}
func (s site) Maintain(ctx context.Context, b flow.Binding) (bool, error) {
	return s.maintenance.Maintain(ctx, b.Plan, b.Lease, b.History)
}
func (s site) credentials(ctx context.Context, p *approval.Plan, l lease.Lease, h reg.History) (cni.Plan, cni.Authority, error) {
	w, err := s.Workload(ctx, flow.Binding{Plan: p, Lease: l, History: h})
	return w.Network, w.Authority, err
}
func (s site) probe(ctx context.Context, p *approval.Plan, l lease.Lease, h reg.History, running time.Time, prepare bool) (readiness.State, time.Time, error) {
	w, err := s.Workload(ctx, flow.Binding{Plan: p, Lease: l, History: h})
	if err != nil {
		return readiness.State{}, time.Time{}, errInvalid
	}
	defer clear(w.Authority.Key)
	if prepare {
		return readiness.State{}, time.Time{}, w.Monitor.PrepareAfter(ctx, w.Authority, running)
	}
	return w.Monitor.QueryAfter(ctx, running)
}

type Manager struct {
	Store    registration.Store
	Sessions *identity.Pool
	Flow     flow.Flow
	Entry    flow.Entry
	Confirm  registration.ConfirmCleanup
	Handoff  controller.HandoffVerifier
	Recheck  controller.HandoffRecheck
}

// Open must run before the cluster and machine controllers copy their store.
// An invalid enrollment must never cause a fallback to the legacy login.
func Open(api client.Client, store registration.Store, ns, dir string) (Manager, error) {
	if dir == "" {
		sessions, err := store.Sessions()
		return Manager{Store: store, Sessions: sessions}, err
	}
	p, err := flow.Prepare(api, ns, dir)
	if err != nil {
		return Manager{}, errInvalid
	}
	var router compute.Router
	p.Service.Coordination = gateway.NewCoordination(p.Site)
	p.Entry.Engine.Coordination = p.Service.Coordination
	registrationLoop := p.Entry.Engine.Pool.Registration
	registrationLoop.Resolver.Catalog = func(ctx context.Context, ref approval.Target, q cloud.CatalogQuery) error {
		return router.Catalog(ctx, ref, q)
	}
	p.Entry.Engine.Pool.Registration = registrationLoop
	p.Lease.Authority = &registrationLoop.Resolver
	p.Entry.Engine.Retire.Quota = &registrationLoop.Resolver
	p.Entry.Engine.Retire.Addresses = p.Lease
	p.Entry.Engine.Retire.Journal = registrationLoop
	store.CurrentPublication = registrationLoop.CurrentPublication
	key := p.Authority.Policy
	router = compute.Router{Store: store, Sites: []compute.Site{{Site: p.Site, Service: p.Service, Journal: p.Authority.Journal, Policy: key, PolicyUID: p.PolicyUID, EvidenceUID: p.EvidenceUID, Binding: p.Binding}}}
	sessions, err := router.Sessions()
	if err != nil {
		return Manager{}, errInvalid
	}
	p.Access.Store, p.Access.Sessions = store, sessions
	s := site{Access: p.Access, entry: endpoint.Controller{API: api, Router: router, Authority: p.Lease, Policy: key, PolicyUID: p.PolicyUID, EvidenceUID: p.EvidenceUID, ImageID: p.ImageID, Origin: p.ListenerURL, Listener: p.Listener, Original: p.Access.Original(registrationLoop)}}
	s.connect(api, router, &p)
	p.Entry.Engine.Site = s
	return Manager{Store: store, Sessions: sessions, Confirm: s.maintenance.Confirm, Handoff: s.life.ConfirmHandoff, Recheck: s.life.RecheckHandoff, Entry: p.Entry, Flow: flow.Directory{API: api, Entries: []flow.Entry{p.Entry}}}, nil
}

func (m Manager) CheckMachine(ctx context.Context, owner *capi.Cluster, z *infra.ZStackCluster, machine *capi.Machine, obj *infra.ZStackMachine) (context.Context, error) {
	scoped, err := m.Store.CheckManagerMachine(ctx, owner, z, machine, obj)
	if err != nil || m.Flow == nil {
		return scoped, err
	}
	scoped, confirm := controller.TrackCleanup(scoped, obj.UID, m.Confirm)
	scoped, err = m.Store.BindCleanup(scoped, confirm)
	if err != nil {
		return nil, err
	}
	return m.Store.WithCleanupTurn(scoped, func(ctx context.Context, work func(context.Context) (string, error)) (string, error) {
		reason, err := gateway.Exclusive(ctx, m.Entry.Engine.Coordination, work)
		if err == gateway.ErrDenied && ctx.Err() == nil {
			return "", registration.ErrCleanupBusy
		}
		return reason, err
	}), nil
}

func (s *site) connect(api client.Client, router compute.Router, p *flow.Prepared) {
	if p.AllowCancellationRoute {
		entry := s.entry
		s.CancelCandidate = func(ctx context.Context, b flow.Binding) (netip.Addr, error) {
			address, err := entry.RetirementCandidate(ctx, b.Lease, b.History)
			if err != nil {
				return netip.Addr{}, errInvalid
			}
			return netip.ParseAddr(address)
		}
		s.CancelAddress = func(ctx context.Context, b flow.Binding) (netip.Addr, error) {
			member, err := entry.CancelMember(ctx, b.Lease, b.History)
			ip, e := netip.ParseAddr(member.Address)
			subnet, parse := netip.ParsePrefix(b.History.Original.Network.NodeCIDR)
			if err != nil || e != nil || parse != nil || !ip.Is4() || !ip.IsPrivate() || !subnet.Contains(ip) ||
				member.Binding.Scope != b.Lease.Target().Key.Scope || member.Binding.ClusterUID != string(b.History.ClusterUID) {
				return netip.Addr{}, errInvalid
			}
			return ip, nil
		}
	}
	guestLoop := guest.Controller{Subject: policy.Subject{Owner: p.Owner, Binding: p.Binding}, API: api, Router: router, Management: p.Management, Namespace: p.Authority.Policy.Namespace, Site: p.Site,
		CleanupUID: p.CleanupUID, MaintenanceUID: p.MaintenanceUID, EvidenceUID: p.EvidenceUID, GuestEvidenceUID: p.GuestEvidenceUID,
		Workload: s.credentials, Probe: s.probe, Load: p.Load}

	life := lifecycle.Controller{API: api, ResizeUID: p.ResizeUID, Router: router, Guest: &guestLoop, DrainConfig: s.drainConfig, Endpoint: s.entry, Registration: p.Entry.Engine.Pool.Registration,
		Addresses: p.Lease, Policy: p.Authority.Policy, PolicyUID: p.PolicyUID, EvidenceUID: p.EvidenceUID, CancelUID: p.CancelUID, ProbeJournal: p.ProbeJournal, Site: p.Site, Owner: p.Owner}
	guestLoop.Cancellation = life.Cancellation
	s.maintenance = &guestLoop
	s.loadPower = guestLoop.Load
	s.life = &life
	p.Entry.Engine.Pool.Inspect = life.Inspect
	p.Entry.Engine.Retire.Source = life
	p.Entry.Engine.Retire.Publisher = &guestLoop
}

func (s site) drainConfig(ctx context.Context, l lease.Lease, h reg.History, system types.UID) (*rest.Config, error) {
	plan, a, err := s.credentials(ctx, nil, l, h)
	if err != nil || system == "" || plan.Target.SystemUID != string(system) {
		clear(a.Key)
		return nil, errInvalid
	}
	return &rest.Config{Host: plan.Target.Server, Timeout: 15 * time.Second, WarningHandler: rest.NoWarnings{},
		Proxy: func(*http.Request) (*url.URL, error) { return nil, nil }, TLSClientConfig: rest.TLSClientConfig{CAData: a.CA, CertData: a.Certificate, KeyData: a.Key}}, nil
}
