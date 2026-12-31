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

package registration

import (
	"context"
	"maps"
	"reflect"
	"time"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/vip"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
)

// Permit comes from the protected site authorizer, never a request field.
// It approves publication, not a VM write. Gateway action grants still require
// the exact machine's protected creation claim.
type Permit struct {
	Binding                                                         webhook.SiteBinding
	ApprovalID, LogDigest, ReservationRevision                      string
	ValidUntil, LogValidUntil                                       time.Time
	Capabilities                                                    c.Decision
	MaxBootstrapBytes                                               int
	CAPZLogs, ProtectedBindings, MetadataIsolated, DeliveryVerified bool
	DedicatedRoot, RetentionVerified, NoManagedBackends             bool
}

type Reconciler struct {
	Resolver  approval.Resolver
	SecretUID types.UID
	// Actor is scoped to a tenant. A delegated submission pins its SA name and UID.
	Submitter delivery.Submitter
	Actor     client.Client
	Template  []byte
	Resolve   func(context.Context, *approval.Plan, lease.Lease) (Permit, error)
	// Fence must synchronously invalidate the previous CAPZ authorization,
	// including its issued sessions. It must be idempotent across CAS retries.
	Fence func(context.Context, History) error
}

func (r Reconciler) manager() lease.Manager {
	return lease.Manager{Reader: r.Resolver.Reader, Writer: r.Resolver.Writer, SystemNamespace: r.Resolver.SystemNamespace, Authority: &r.Resolver}
}

func (r Reconciler) check(ctx context.Context, p *approval.Plan, l lease.Lease) (Permit, error) {
	m := r.manager()
	if r.Resolve == nil || r.Fence == nil || l.Approval() != p.Approvals.Endpoint {
		return Permit{}, ErrGrant
	}
	a, err := r.Resolve(ctx, p, l)
	if err != nil || a.Binding != p.Grant.Binding || a.ApprovalID == "" || a.ReservationRevision != l.ReservationRevision ||
		a.Capabilities != c.Allowed || a.LogDigest != p.LogDigest || !a.LogValidUntil.Equal(p.Report.ValidUntil) || !a.CAPZLogs ||
		a.MaxBootstrapBytes <= 0 || !a.ProtectedBindings || !a.MetadataIsolated || !a.DeliveryVerified {
		return Permit{}, ErrGrant
	}
	live, err := m.Current(ctx, p)
	now := time.Now()
	if err != nil || live != l || !now.Before(a.ValidUntil) || !now.Before(a.LogValidUntil) || !now.Before(p.PublicationUntil) || !now.Before(p.Approvals.ValidUntil) {
		return Permit{}, ErrGrant
	}
	return a, nil
}

// Withdraw is called on an independently established revocation. Keep the
// journal for late results and retirement. Never remove a renewed revision.
func (r Reconciler) Withdraw(ctx context.Context, ref approval.Target, revision string) error {
	if r.Fence == nil || revision == "" {
		return ErrGrant
	}
	return r.update(ctx, ref, func(h *History, v *volume) error {
		if h.Target != ref {
			return ErrOwner
		}
		if h.Revision == "" {
			return nil
		}
		if h.Revision != revision {
			return ErrOwner
		}
		if err := r.Fence(ctx, *h); err != nil {
			return ErrGrant
		}
		return v.replace(h, nil)
	}, func() error { return ctx.Err() })
}

func (h History) matches(p *approval.Plan, l lease.Lease) bool {
	original := p.Request
	if h.ClusterUID != "" {
		original.Workers.Replicas = h.Original.Workers.Replicas
	}
	return h.Target == p.Target && h.Principal == p.Approvals.Principal && h.PrincipalUID == p.Approvals.PrincipalUID &&
		h.PolicyUID == l.PolicyUID && h.Original == original && h.Frontend == l.Frontend
}

func (r Reconciler) submit(ctx context.Context, p *approval.Plan, l lease.Lease) (lease.Receipt, error) {
	var result lease.Receipt
	if err := vip.CheckSubmission(ctx, r.manager(), p); err != nil {
		return result, err
	}
	fence := func() error { _, err := r.check(ctx, p, l); return err }
	if err := r.update(ctx, p.Target, func(h *History, _ *volume) error {
		if h.Target.UID == "" && l.ClusterUID == "" {
			*h = History{Target: p.Target, Original: p.Request, Frontend: l.Frontend, PolicyUID: l.PolicyUID, Principal: p.Approvals.Principal, PrincipalUID: p.Approvals.PrincipalUID, Objects: map[string]types.UID{}}
		}
		if !h.matches(p, l) || l.ClusterUID != "" && (h.ClusterUID != l.ClusterUID || h.InfrastructureUID != l.InfrastructureUID || h.Declaration != l.Declaration) {
			return ErrOwner
		}
		return nil
	}, fence); err != nil {
		return result, err
	}
	h, err := r.ReadOriginal(ctx, p.Target)
	if err != nil {
		return result, err
	}
	j := delivery.Journal{Submitter: r.Submitter, Original: h.Original, Declaration: h.Declaration, Objects: h.Objects, BoundInfrastructure: l.InfrastructureUID}
	j.Checkpoint = func(_ context.Context, declaration string, objects map[string]types.UID) error {
		if declaration == h.Declaration && maps.Equal(objects, h.Objects) {
			return fence()
		}
		return r.update(ctx, p.Target, func(current *History, _ *volume) error {
			if !current.matches(p, l) || current.ClusterUID != "" || current.Declaration != "" && current.Declaration != declaration || len(objects) > 7 {
				return ErrOwner
			}
			for key, id := range current.Objects {
				if objects[key] != id {
					return ErrOwner
				}
			}
			current.Declaration, current.Objects = declaration, objects
			h = *current
			return nil
		}, fence)
	}
	s, err := delivery.SubmitManaged(ctx, r.Actor, p.Request, p.Approvals, r.Template, j)
	if err != nil {
		return result, err
	}
	return lease.Receipt{RequestUID: p.Target.UID, Declaration: h.Declaration, Submission: s}, nil
}

// Reconcile records the original declaration before submitting any object.
// A crash after Bind must recover from pinned dual UIDs without asking IPAM
// to make the address available again or writing the cluster annotation.
func (r Reconciler) Reconcile(ctx context.Context, ref approval.Target) (History, error) {
	m := r.manager()
	p, err := r.Resolver.Prepare(ctx, ref)
	if err != nil {
		return History{}, err
	}
	l, err := m.Reserve(ctx, p)
	if err != nil {
		return History{}, err
	}
	p, err = r.Resolver.ForSubmission(ctx, p, l.Approval())
	if err != nil {
		return History{}, err
	}
	receipt, err := r.submit(ctx, p, l)
	if err != nil {
		return History{}, err
	}
	if l.ClusterUID == "" {
		err = r.update(ctx, ref, func(h *History, _ *volume) error {
			if !h.matches(p, l) || h.Declaration != receipt.Declaration || len(h.Objects) != 7 ||
				h.Objects["Cluster/"+l.Name] != receipt.ClusterUID || h.Objects["ZStackCluster/"+l.Name] != receipt.InfrastructureUID {
				return ErrOwner
			}
			h.ClusterUID, h.InfrastructureUID = receipt.ClusterUID, receipt.InfrastructureUID
			return nil
		}, func() error { _, e := r.check(ctx, p, l); return e })
		if err != nil {
			return History{}, err
		}
		l, err = m.Bind(ctx, p, receipt)
		if err != nil {
			return History{}, err
		}
		p, err = r.Resolver.ForSubmission(ctx, p, l.Approval())
		if err != nil {
			return History{}, err
		}
	}
	return r.publish(ctx, p, l)
}

func (r Reconciler) publish(ctx context.Context, p *approval.Plan, l lease.Lease) (History, error) {
	permit, err := r.check(ctx, p, l)
	if err != nil {
		return History{}, err
	}
	entry := project(p, l, permit)
	var result History
	err = r.update(ctx, p.Target, func(h *History, v *volume) error {
		if !h.matches(p, l) || h.ClusterUID != l.ClusterUID || h.InfrastructureUID != l.InfrastructureUID ||
			h.Declaration != l.Declaration || h.ExternalID != "" && h.ExternalID != l.Approval().ExternalID {
			return ErrOwner
		}
		if h.Revision == "" && h.ApprovalID == permit.ApprovalID && h.Binding == permit.Binding {
			return ErrGrant
		}
		if h.Revision != "" && (h.Binding != permit.Binding || h.ApprovalID != permit.ApprovalID) {
			if r.Fence(ctx, *h) != nil {
				return ErrGrant
			}
		}
		if e := v.replace(h, &entry); e != nil {
			return e
		}
		h.ExternalID, h.Binding, h.ApprovalID, h.Until = l.Approval().ExternalID, permit.Binding, permit.ApprovalID, entry.ValidUntil
		result = *h
		return nil
	}, func() error {
		current, e := r.check(ctx, p, l)
		if e != nil || current != permit {
			return ErrGrant
		}
		return nil
	})
	if err != nil {
		return History{}, err
	}
	return result, nil
}

// CurrentPublication is wired to registration.Store.CurrentPublication by
// the management controller. Never use the mounted revision as live approval.
func (r Reconciler) CurrentPublication(ctx context.Context, uid, revision string) bool {
	_, _, ok := r.CurrentPlan(ctx, uid, revision)
	return ok
}

// CurrentPlan returns the exact plan and lease checked against a fresh
// publication. The caller must not cache them across reconciliations.
func (r Reconciler) CurrentPlan(ctx context.Context, uid, revision string) (*approval.Plan, lease.Lease, bool) {
	return r.currentPlan(ctx, uid, revision, nil)
}

// CurrentPlanFor requires the full original record read by the caller, not
// just the projection revision. Both checks below use fresh protected reads.
func (r Reconciler) CurrentPlanFor(ctx context.Context, original History) (*approval.Plan, lease.Lease, bool) {
	return r.currentPlan(ctx, string(original.Target.UID), original.Revision, &original)
}

func (r Reconciler) currentPlan(ctx context.Context, uid, revision string, original *History) (*approval.Plan, lease.Lease, bool) {
	v, err := r.load(ctx)
	if err != nil || revision == "" {
		return nil, lease.Lease{}, false
	}
	h, ok := v.records[types.UID(uid)]
	if !ok || h.Revision != revision || !time.Now().Before(h.Until) || original != nil && !reflect.DeepEqual(*original, h) {
		return nil, lease.Lease{}, false
	}
	var l lease.Lease
	p, err := r.Resolver.Published(ctx, h.Target, func(plan *approval.Plan) (delivery.EndpointApproval, error) {
		live, e := r.manager().Current(ctx, plan)
		if e != nil || live.ClusterUID == "" || live.InfrastructureUID == "" || live.ClusterUID != h.ClusterUID || live.InfrastructureUID != h.InfrastructureUID || live.Declaration != h.Declaration {
			return delivery.EndpointApproval{}, ErrOwner
		}
		l = live
		return live.Approval(), nil
	})
	if err != nil || !h.matches(p, l) {
		return nil, lease.Lease{}, false
	}
	permit, err := r.check(ctx, p, l)
	if err != nil || permit.Binding != h.Binding || permit.ApprovalID != h.ApprovalID || permit.ValidUntil.Before(h.Until) {
		return nil, lease.Lease{}, false
	}
	// check re-read the exact lease after resolving the permit. Fence the
	// site and original publication here so callers need no third lease read.
	if r.Resolver.CheckCurrent(ctx, p) != nil {
		return nil, lease.Lease{}, false
	}
	latest, err := r.load(ctx)
	if err != nil || !reflect.DeepEqual(latest.records[h.Target.UID], h) || p.PublicationUntil.Before(h.Until) || !time.Now().Before(p.Approvals.ValidUntil) {
		return nil, lease.Lease{}, false
	}
	// A refreshed CAPZ scan, SDK or site policy can invalidate a previously
	// released record without changing the Secret carrying the login.
	row := project(p, l, permit)
	row.ValidUntil = h.Until
	_, current, err := reg.MergeProjection(latest.secret.Data[documentKey], string(h.ClusterUID), revision, &row)
	if err != nil || current != revision || !time.Now().Before(h.Until) || !time.Now().Before(p.Approvals.ValidUntil) || ctx.Err() != nil {
		return nil, lease.Lease{}, false
	}
	return p, l, true
}
