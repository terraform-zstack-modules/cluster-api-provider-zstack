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
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/cleanup"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/cni"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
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
	PowerPending(context.Context, approval.Target) (power, checking bool, err error)
	PowerBinding(context.Context, approval.Target) (Binding, error)
	PrepareRecovery(context.Context, Binding) (bool, error)
	ResumePower(context.Context, Binding) (bool, error)
	Resume(context.Context, Binding) (bool, error)
	Attach(context.Context, Binding) (bool, error)
	Workload(context.Context, Binding) (Workload, error)
	PrepareObserver(context.Context, Binding) error
	Maintain(context.Context, Binding) (bool, error)
}

type Engine struct {
	Coordination *gateway.Coordination
	Pool         pool.Reconciler
	Retire       retirement.Reconciler
	Site         Site
}

func (e Engine) Cancel(ctx context.Context, ref approval.Target) (Progress, error) {
	phase, err := gateway.Exclusive(ctx, e.Coordination, func(ctx context.Context) (retirement.Phase, error) {
		return e.Retire.Reconcile(ctx, ref)
	})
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
	// Reconcile has already submitted and published. Use one independent
	// online check of that exact revision, including the bound endpoint,
	// permit, lease, template and quota, before considering maintenance.
	p, l, ok := reg.CurrentPlan(ctx, string(ref.UID), h.Revision)
	if !ok || p.Target != ref || p.Generation != generation || p.Grant.Binding != h.Binding ||
		l.RequestUID != ref.UID || l.ClusterUID != h.ClusterUID || l.InfrastructureUID != h.InfrastructureUID ||
		l.Declaration != h.Declaration || a.CheckCurrent(ctx, p) != nil || ctx.Err() != nil {
		return Binding{}, errChanged
	}
	return Binding{p, l, h}, nil
}

var errRefreshPublication = errors.New("RefreshPublication")

// resumePower gives an already claimed transition priority over replaying
// submission and attachment. Only an independently verified, live publication
// can be used. Resume still owns all task, permit and session checks.
func (e Engine) resumePower(ctx context.Context, ref approval.Target, generation int64) (Progress, error) {
	return e.resumeClaim(ctx, ref, generation, false)
}

func (e Engine) resumeClaim(ctx context.Context, ref approval.Target, generation int64, checking bool) (Progress, error) {
	b, err := e.Site.PowerBinding(ctx, ref)
	if err != nil {
		return Progress{}, errRefreshPublication
	}
	p, l, h := b.Plan, b.Lease, b.History
	if p == nil || p.Target != ref || p.Generation != generation || p.Grant.Binding != h.Binding ||
		h.Target != ref || h.Revision == "" || h.ClusterUID == "" || h.InfrastructureUID == "" ||
		l.RequestUID != ref.UID || l.ClusterUID != h.ClusterUID || l.InfrastructureUID != h.InfrastructureUID || l.Declaration != h.Declaration || ctx.Err() != nil {
		return Progress{}, errChanged
	}
	var pending bool
	if checking {
		pending, err = e.resumeMaintenance(ctx, b, true)
	} else {
		pending, err = e.Site.ResumePower(ctx, b)
	}
	if err != nil || !pending {
		return Progress{}, errChanged
	}
	return Progress{Stage: VerifyingCleanup, ClusterUID: h.ClusterUID, InfrastructureUID: h.InfrastructureUID}, nil
}

func (e Engine) Advance(ctx context.Context, ref approval.Target, generation int64) (Progress, error) {
	if e.Site == nil || ref.UID == "" || generation < 1 {
		return Progress{}, errChanged
	}
	urgent, checking, readErr := e.Site.PowerPending(ctx, ref)
	if readErr != nil {
		return Progress{}, errChanged
	}
	if urgent {
		progress, err := gateway.Exclusive(ctx, e.Coordination, func(ctx context.Context) (Progress, error) {
			return e.resumePower(ctx, ref, generation)
		})
		// Only a failed load before ResumePower can fall back to the full
		// registration path. It fences replaced grants and rechecks the
		// original lease and declaration before resuming any existing task.
		if err != errRefreshPublication || ctx.Err() != nil {
			return progress, err
		}
	}
	if checking {
		// Do not replay submission while a recovered machine is waiting for
		// its short-lived controller receipt. Probe without holding the gate.
		progress, err := e.resumeClaim(ctx, ref, generation, true)
		if err != errRefreshPublication || ctx.Err() != nil {
			return progress, err
		}
	}
	b, err := e.bind(ctx, ref, generation)
	if err != nil {
		return Progress{}, err
	}
	reg := e.Pool.Registration
	valid := func() bool {
		return ctx.Err() == nil && reg.Resolver.CheckCurrent(ctx, b.Plan) == nil && reg.CurrentPublication(ctx, string(ref.UID), b.History.Revision)
	}
	pending, err := e.resume(ctx, b)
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

// A workload probe can outlive the short cleanup evidence. Let the
// machine controller confirm its own live pair while the probe runs.
func (e Engine) resume(ctx context.Context, b Binding) (bool, error) {
	return e.resumeMaintenance(ctx, b, false)
}

func (e Engine) resumeMaintenance(ctx context.Context, b Binding, claimedOnly bool) (bool, error) {
	prepared, err := e.Site.PrepareRecovery(ctx, b)
	if err != nil || ctx.Err() != nil {
		return false, errChanged
	}
	if prepared {
		// The probe may outlast online preflight. Reload only the original
		// publication and never fall through to another operation on this turn.
		live, err := e.Site.PowerBinding(ctx, b.History.Target)
		if err != nil || live.Plan == nil || b.Plan == nil || live.Plan.Target != b.Plan.Target || live.Plan.Generation != b.Plan.Generation ||
			live.Lease != b.Lease || live.History.Target != b.History.Target || live.History.Revision != b.History.Revision ||
			live.History.Binding != b.History.Binding || live.Plan.Grant.Binding != live.History.Binding {
			return false, errChanged
		}
		pending, err := gateway.Exclusive(ctx, e.Coordination, func(ctx context.Context) (bool, error) { return e.Site.ResumePower(ctx, live) })
		if err != nil || !pending {
			return false, errChanged
		}
		return true, nil
	}
	if claimedOnly {
		// No audit yet or the record disappeared. Never fall through to
		// scale-down on the basis of a maintenance scheduling hint.
		return gateway.Exclusive(ctx, e.Coordination, func(ctx context.Context) (bool, error) { return e.Site.ResumePower(ctx, b) })
	}
	return gateway.Exclusive(ctx, e.Coordination, func(ctx context.Context) (bool, error) { return e.Site.Resume(ctx, b) })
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
	return e.afterPool(ctx, b, s, valid, w, r)
}

func (e Engine) afterPool(ctx context.Context, b Binding, s Progress, valid func() bool, w Workload, r pool.Result) (Progress, error) {
	if !r.Settled {
		if !valid() || e.Site.PrepareObserver(ctx, b) != nil || !valid() {
			return Progress{}, errChanged
		}
		s.Stage = Scaling
		if r.Pool.Phase == "DrainBlocked" {
			s.Stage = Draining
		}
		return s, nil
	}
	if !valid() {
		return Progress{}, errChanged
	}
	clean, err := gateway.Exclusive(ctx, e.Coordination, func(ctx context.Context) (bool, error) {
		return e.Site.Maintain(ctx, b)
	})
	if err != nil {
		if cause := cleanup.Failure(err); cause != nil {
			return Progress{}, cause
		}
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
	if reason := cleanup.Failure(err); reason != nil {
		return reason.Error()
	}
	if reason := publicFailure(err); reason != errChanged {
		return reason.Error()
	}
	return "Unverified"
}
