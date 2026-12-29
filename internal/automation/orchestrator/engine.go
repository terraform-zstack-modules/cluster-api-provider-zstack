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

package orchestrator

import (
	"context"
	"errors"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/cni"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/pool"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/readiness"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/retirement"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
)

var errChanged = errors.New("RequestAuthorityChanged")

// Binding is read again after registration, including on leader changes.
// Neither stage nor cluster IDs are recovered from the request status.
type Binding struct {
	Plan    *approval.Plan
	Lease   lease.Lease
	History registration.History
}

type Workload struct {
	Network   cni.Plan
	Lock      []byte
	Authority cni.Authority
	Monitor   readiness.Monitor
}

type Site interface {
	Resume(context.Context, Binding) (bool, error)
	Attach(context.Context, Binding) (bool, error)
	Workload(context.Context, Binding) (Workload, error)
	Maintain(context.Context, Binding) (bool, error)
}

type Engine struct {
	Pool   pool.Reconciler
	Retire retirement.Reconciler
	Site   Site
}

func (e Engine) Cancel(ctx context.Context, ref approval.Target) (Progress, error) {
	phase, err := e.Retire.Reconcile(ctx, ref)
	if err != nil {
		return Progress{}, errChanged
	}
	if phase == retirement.Done {
		return Progress{Stage: Released}, nil
	}
	return Progress{Stage: Cancelling}, nil
}

func (e Engine) bind(ctx context.Context, ref approval.Target, generation int64) (Binding, error) {
	reg := e.Pool.Registration
	a := &reg.Resolver
	var obj infra.ZStackClusterRequest
	if e.Site == nil || a.Reader == nil || a.Reader.Get(ctx, ref.Key, &obj) != nil || ref.UID == "" || obj.UID != ref.UID || obj.Generation != generation || obj.DeletionTimestamp != nil {
		return Binding{}, errChanged
	}
	h, err := reg.Reconcile(ctx, ref)
	if err != nil {
		return Binding{}, publicFailure(err)
	}
	if h.Target != ref || h.ClusterUID == "" || h.InfrastructureUID == "" || h.Revision == "" {
		return Binding{}, errChanged
	}
	p, err := a.Prepare(ctx, ref)
	if err != nil || p.Generation != generation || p.Grant.Binding != h.Binding {
		return Binding{}, errChanged
	}
	manager := lease.Manager{Reader: a.Reader, Writer: a.Writer, SystemNamespace: a.SystemNamespace, Authority: a}
	l, err := manager.Current(ctx, p)
	if err != nil || l.ClusterUID != h.ClusterUID || l.InfrastructureUID != h.InfrastructureUID || l.Declaration != h.Declaration {
		return Binding{}, errChanged
	}
	p, err = a.ForSubmission(ctx, p, l.Approval())
	if err != nil {
		return Binding{}, errChanged
	}
	return Binding{p, l, h}, nil
}

func (e Engine) Advance(ctx context.Context, ref approval.Target, generation int64) (Progress, error) {
	b, err := e.bind(ctx, ref, generation)
	if err != nil {
		return Progress{}, err
	}
	reg := e.Pool.Registration
	valid := func() bool {
		return ctx.Err() == nil && reg.Resolver.CheckCurrent(ctx, b.Plan) == nil && reg.CurrentPublication(ctx, string(ref.UID), b.History.Revision)
	}
	if !valid() {
		return Progress{}, errChanged
	}
	pending, err := e.Site.Resume(ctx, b)
	if err != nil {
		return Progress{}, errChanged
	}
	if pending {
		return Progress{Stage: VerifyingCleanup, ClusterUID: b.History.ClusterUID, InfrastructureUID: b.History.InfrastructureUID}, nil
	}
	if !valid() {
		return Progress{}, errChanged
	}
	ready, err := e.Site.Attach(ctx, b)
	if err != nil {
		return Progress{}, errChanged
	}
	s := Progress{Stage: Registered, ClusterUID: b.History.ClusterUID, InfrastructureUID: b.History.InfrastructureUID}
	if !ready {
		return s, nil
	}
	if !valid() {
		return Progress{}, errChanged
	}
	return e.converge(ctx, b, s, valid)
}

func (e Engine) converge(ctx context.Context, b Binding, s Progress, valid func() bool) (Progress, error) {
	ref, generation := b.Plan.Target, b.Plan.Generation
	w, err := e.Site.Workload(ctx, b)
	defer clear(w.Authority.Key)
	if err != nil || w.Network.ClusterUID != s.ClusterUID || w.Monitor.Target.ClusterUID != s.ClusterUID || w.Network.Management != w.Monitor.Management || !w.sameCA() || !valid() {
		return Progress{}, errChanged
	}
	n, err := w.Network.Reconcile(ctx, w.Authority, w.Lock)
	if err != nil {
		return Progress{}, errChanged
	}
	if !n.Installed || !n.CalicoReady || !n.DNSReady {
		s.Stage = InstallingNetwork
		return s, nil
	}
	if !valid() {
		return Progress{}, errChanged
	}
	r, err := e.Pool.Reconcile(ctx, ref)
	if err != nil || r.Generation != generation {
		return Progress{}, errChanged
	}
	if !r.Settled {
		s.Stage = Scaling
		if r.Pool.Phase == "DrainBlocked" {
			s.Stage = Draining
		}
		return s, nil
	}
	if !valid() {
		return Progress{}, errChanged
	}
	clean, err := e.Site.Maintain(ctx, b)
	if err != nil {
		return Progress{}, errChanged
	}
	if !clean {
		s.Stage = VerifyingCleanup
		return s, nil
	}
	if !valid() {
		return Progress{}, errChanged
	}
	state, err := w.Monitor.Reconcile(ctx, w.Authority)
	if err != nil && !errors.Is(err, readiness.ErrPending) || !valid() {
		return Progress{}, errChanged
	}
	s.Stage = decision(r.Degraded, state, err)
	return s, nil
}

func decision(single bool, state readiness.State, err error) Stage {
	if !state.CleanupConfirmed {
		return VerifyingCleanup
	}
	if err == nil && (single && !state.BusinessReady && state.Reason == cluster.ProbeDegraded || !single && state.BusinessReady && state.Reason == cluster.ProbePassed) {
		return Delivered
	}
	return Probing
}

// Map only known classifications. Do not serialize wrapped causes,
// remote responses, principal names or locations into a tenant status.
func publicFailure(err error) error {
	for _, reason := range []error{
		approval.ErrCatalog, approval.ErrEvidence, approval.ErrExpired, approval.ErrEndpoint,
		lease.ErrMode, lease.ErrLedger, lease.ErrEvidence, lease.ErrOwner, lease.ErrUnavailable,
		registration.ErrLedger, registration.ErrCapacity, registration.ErrOwner, registration.ErrGrant,
	} {
		if errors.Is(err, reason) {
			return reason
		}
	}
	return errChanged
}

func BlockedReason(err error) string {
	if reason := publicFailure(err); reason != errChanged {
		return reason.Error()
	}
	return "Unverified"
}
