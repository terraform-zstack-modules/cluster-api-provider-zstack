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

// Package endpoint connects the original creation record and the independently
// issued listener delegation. It cannot grant itself membership authority.
package endpoint

import (
	"context"
	"crypto/sha256"
	"fmt"
	"time"

	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	strict "sigs.k8s.io/json"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/frontend"
	g "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/compute"
	auto "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
)

const ProjectionKey = "listener.json"

// Projection is issued by the site. A nil Delegation only requests
// discovery. It is never sufficient to read or mutate a listener.
type Projection struct {
	FreshUntil   time.Time
	ClientSHA256 string
	Create       c.Operation
	Binding      lease.Binding
	Network      cloud.EndpointNetwork
	Delegation   *frontend.Delegation
}

type Controller struct {
	API                    client.Reader
	Router                 compute.Router
	Authority              frontend.Authority
	Policy                 client.ObjectKey
	PolicyUID, EvidenceUID types.UID
	ImageID, Origin        string
	Listener               frontend.Credentials
	Original               func(context.Context, lease.Lease) (frontend.Credentials, error)
}

func (a Controller) Attach(ctx context.Context, p *approval.Plan, l lease.Lease, h auto.History) (bool, error) {
	if p == nil || p.Target != h.Target || a.Authority == nil {
		return false, g.ErrDenied
	}
	now, e := a.Authority.Current(ctx, p)
	if e != nil || now != l {
		return false, g.ErrDenied
	}
	return a.advance(ctx, p, l, h)
}
func (a Controller) Detach(ctx context.Context, ref approval.Target, l lease.Lease, h auto.History) (bool, error) {
	if ref != h.Target || a.Authority == nil {
		return false, g.ErrDenied
	}
	now, e := a.Authority.Retiring(ctx, ref)
	if e != nil || now != l {
		return false, g.ErrDenied
	}
	return a.advance(ctx, nil, l, h)
}

func bound(l lease.Lease, h auto.History) bool {
	return h.Target.Key == (client.ObjectKey{Namespace: l.Namespace, Name: l.Name}) && h.Target.UID != "" && h.Target.UID == l.RequestUID && h.ClusterUID != "" && h.InfrastructureUID != "" && h.ClusterUID == l.ClusterUID && h.InfrastructureUID == l.InfrastructureUID &&
		h.Frontend == l.Frontend && h.Declaration != "" && h.Declaration == l.Declaration && h.ExternalID != "" && h.ExternalID == l.Approval().ExternalID && len(h.Objects) == 7 && h.Objects["Cluster/"+l.Name] == l.ClusterUID && h.Objects["ZStackCluster/"+l.Name] == l.InfrastructureUID
}

func (a Controller) projection(ctx context.Context, l lease.Lease) (Projection, error) {
	var cm core.ConfigMap
	if a.API == nil || a.Policy.Namespace == l.Namespace || a.PolicyUID == "" || a.API.Get(ctx, a.Policy, &cm) != nil || cm.UID != a.PolicyUID || cm.DeletionTimestamp != nil || !a.Listener.Valid() {
		return Projection{}, g.ErrDenied
	}
	var list []Projection
	if extra, err := strict.UnmarshalStrict([]byte(cm.Data[ProjectionKey]), &list); err != nil || len(extra) > 0 {
		return Projection{}, g.ErrDenied
	}
	var out Projection
	for _, row := range list {
		if row.Binding != l.Binding {
			continue
		}
		if !time.Now().Before(row.FreshUntil) || out.Binding.RequestUID != "" || row.ClientSHA256 != fmt.Sprintf("%x", sha256.Sum256(a.Listener.Certificate.Certificate[0])) || row.Create.Check(l.Target().Key.Scope, c.Create) != c.NoFailure || row.Create.Binding.ClusterUID != string(l.ClusterUID) {
			return Projection{}, g.ErrDenied
		}
		out = row
	}
	if out.Binding.RequestUID == "" {
		return Projection{}, g.ErrDenied
	}
	return out, nil
}

func (a Controller) evidence(ctx context.Context, l lease.Lease, op c.Operation) (g.Evidence, error) {
	rows, err := g.ReadEvidence(ctx, a.API, client.ObjectKey{Namespace: a.Policy.Namespace, Name: g.EvidenceName}, a.EvidenceUID)
	if err != nil {
		return g.Evidence{}, g.ErrDenied
	}
	for _, e := range rows {
		if e.Create == op && e.Outcome == c.Completed && e.RequestUID == string(l.RequestUID) && e.InfrastructureUID == string(l.InfrastructureUID) && e.Site.Scope == l.Target().Key.Scope && e.Site.AccountUUID == l.AccountUUID && e.ImageID == a.ImageID && e.NetworkID == l.NetworkID {
			return e, nil
		}
	}
	return g.Evidence{}, g.ErrDenied
}

func (a Controller) advance(ctx context.Context, p *approval.Plan, l lease.Lease, h auto.History) (bool, error) {
	if !bound(l, h) {
		return false, g.ErrDenied
	}
	row, err := a.projection(ctx, l)
	if err != nil {
		return false, err
	}
	item, err := a.evidence(ctx, l, row.Create)
	if err != nil {
		return false, err
	}
	if row.Delegation == nil {
		return false, a.Router.Discover(ctx, l.Binding, item)
	}
	d := *row.Delegation
	if d.Retiring != (p == nil) || d.Binding != l.Binding || d.AccountUUID != l.AccountUUID || d.ReservationRevision != l.ReservationRevision || d.Grant.Target != l.Target() ||
		d.Grant.ValidateDelegation(l.Target(), row.Network) != c.NoFailure || item.Inventory == nil || item.ObservedAt.After(time.Now()) {
		return false, g.ErrDenied
	}
	plan := d.Grant.Plan
	if d.Retiring && (plan.Old != item.Inventory.Member || plan.New != (cloud.Member{})) || !d.Retiring && (plan.New != item.Inventory.Member || plan.Old != (cloud.Member{})) {
		return false, g.ErrDenied
	}
	return a.apply(ctx, p, l, h, item, d)
}

func (a Controller) apply(ctx context.Context, p *approval.Plan, l lease.Lease, h auto.History, item g.Evidence, d frontend.Delegation) (bool, error) {
	created := a.creation(l, item, d)
	api, err := a.Router.Frontend(d, a.ImageID, created)
	if err != nil {
		return false, err
	}
	ctl := frontend.Controller{Authority: a.Authority, Created: created, Origin: a.Origin, Listener: a.Listener}
	var done bool
	var reason c.Reason
	if p == nil {
		done, reason = ctl.Retire(ctx, api, h.Target, d)
	} else {
		if a.Original == nil {
			return false, g.ErrDenied
		}
		ctl.Original, err = a.Original(ctx, l)
		if err != nil {
			return false, g.ErrDenied
		}
		done, reason = ctl.Reconcile(ctx, api, p, d)
	}
	if reason != c.NoFailure {
		return false, g.ErrUncertain
	}
	return done, nil
}

func (a Controller) creation(l lease.Lease, item g.Evidence, d frontend.Delegation) func(context.Context, c.Binding) (frontend.Creation, error) {
	return func(ctx context.Context, b c.Binding) (frontend.Creation, error) {
		live, e := a.projection(ctx, l)
		if e != nil || live.Delegation == nil || *live.Delegation != d || live.Create != item.Create || b != item.Create.Binding {
			return frontend.Creation{}, g.ErrDenied
		}
		v, e := a.evidence(ctx, l, item.Create)
		if e != nil || v.Inventory == nil || v.Inventory.Member != item.Inventory.Member || v.TaskID != item.TaskID {
			return frontend.Creation{}, g.ErrDenied
		}
		return frontend.Creation{Operation: v.Create, Receipt: c.NewReceipt(v.Outcome, v.TaskID, c.NoFailure), OriginalTaskID: v.TaskID, NetworkID: v.NetworkID}, nil
	}
}

// RetirementCandidate is a routing hint only. Before any credential read,
// CancelMember must independently confirm this member is still authorized,
// protected, present and running at the same address.
func (a Controller) RetirementCandidate(ctx context.Context, l lease.Lease, h auto.History) (string, error) {
	if !bound(l, h) {
		return "", g.ErrDenied
	}
	row, err := a.projection(ctx, l)
	if err != nil || row.Delegation == nil {
		return "", g.ErrDenied
	}
	d := row.Delegation
	m := d.Grant.Plan.Old
	if !d.Retiring || d.Binding != l.Binding || d.Grant.Target != l.Target() || m.Binding != row.Create.Binding || m.Address == "" {
		return "", g.ErrDenied
	}
	return m.Address, nil
}

func (a Controller) CancelMember(ctx context.Context, l lease.Lease, h auto.History) (cloud.Member, error) {
	if a.Authority == nil || !bound(l, h) {
		return cloud.Member{}, g.ErrDenied
	}
	now, err := a.Authority.Retiring(ctx, h.Target)
	if err != nil || now != l {
		return cloud.Member{}, g.ErrDenied
	}
	row, err := a.projection(ctx, l)
	if err != nil || row.Delegation == nil {
		return cloud.Member{}, g.ErrDenied
	}
	d := *row.Delegation
	item, err := a.evidence(ctx, l, row.Create)
	m := d.Grant.Plan.Old
	if err != nil || item.Inventory == nil || item.Inventory.Member != m || m.Binding != item.Create.Binding || !d.Retiring || d.Binding != l.Binding || d.AccountUUID != l.AccountUUID || d.ReservationRevision != l.ReservationRevision || d.Grant.Target != l.Target() || d.Grant.ValidateDelegation(l.Target(), row.Network) != c.NoFailure {
		return cloud.Member{}, g.ErrDenied
	}
	api, err := a.Router.Frontend(d, a.ImageID, a.creation(l, item, d))
	verifier, ok := api.(interface {
		VerifyMember(context.Context, network.Key, cloud.Member, bool) c.Reason
	})
	if err != nil || !ok || verifier.VerifyMember(ctx, l.Target().Key, m, false) != c.NoFailure {
		return cloud.Member{}, g.ErrDenied
	}
	inst, err := a.Router.Lookup(ctx, l.Binding, item)
	if err != nil || !inst.Running || !inst.Protected || inst.Binding != m.Binding || inst.State != c.Present {
		return cloud.Member{}, g.ErrDenied
	}
	now, err = a.Authority.Retiring(ctx, h.Target)
	if err != nil || now != l {
		return cloud.Member{}, g.ErrDenied
	}
	return m, nil
}
