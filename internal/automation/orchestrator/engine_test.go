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
	"fmt"
	"testing"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/cleanup"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/pool"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/readiness"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
)

func TestDeliveryDecision(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		single, ready, clean bool
		reason               string
		err                  error
		want                 Stage
	}{
		{"ready", false, true, true, cluster.ProbePassed, nil, Delivered},
		{"pending cleanup", false, true, false, cluster.ProbePassed, nil, VerifyingCleanup},
		{"unknown", false, true, true, cluster.ProbePassed, readiness.ErrPending, Probing},
		{"stale probe", false, false, true, cluster.ProbePassed, nil, Probing},
		{"single worker", true, false, true, cluster.ProbeDegraded, nil, Delivered},
		{"single cleanup pending", true, false, false, cluster.ProbeDegraded, nil, VerifyingCleanup},
		{"prior size", true, true, true, cluster.ProbePassed, nil, Probing},
		{"prior degraded", false, false, true, cluster.ProbeDegraded, nil, Probing},
		{"unexpected probe", false, true, true, cluster.ProbeDegraded, nil, Probing},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := readiness.State{Reason: tc.reason, BusinessReady: tc.ready, CleanupConfirmed: tc.clean}
			if got := decision(tc.single, s, tc.err); got != tc.want {
				t.Fatalf("decision=%d want %d", got, tc.want)
			}
		})
	}
}

type staleSite struct {
	Site
	revoked bool
}

func (s *staleSite) Workload(context.Context, Binding) (Workload, error) {
	s.revoked = true
	var w Workload
	w.Authority.CA = []byte("test-root")
	w.pinCA(w.Authority.CA)
	return w, nil
}
func TestRecheckBeforeNetwork(t *testing.T) {
	s := &staleSite{}
	checked := false
	_, err := (Engine{Site: s}).converge(t.Context(), Binding{Plan: &approval.Plan{}}, Progress{}, func() bool { checked = s.revoked; return !s.revoked })
	if err != errChanged || !checked {
		t.Fatal("workload discovery did not fence changed request")
	}
}

type preparingSite struct {
	Site
	calls int
	err   error
}

func (s *preparingSite) PrepareObserver(context.Context, Binding) error { s.calls++; return s.err }

func TestObserverBeforePoolSettles(t *testing.T) {
	for _, tc := range []struct {
		name       string
		revokedAt  int
		installErr error
		calls      int
		want       error
	}{
		{"pending worker", 0, nil, 1, nil},
		{"revoked before install", 1, nil, 0, errChanged},
		{"revoked during install", 2, nil, 1, errChanged},
		{"binding rejected", 0, errChanged, 1, errChanged},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &preparingSite{err: tc.installErr}
			checks := 0
			valid := func() bool { checks++; return checks != tc.revokedAt }
			got, err := (Engine{Site: s}).afterPool(t.Context(), Binding{}, Progress{}, valid, Workload{}, pool.Result{})
			if err != tc.want || s.calls != tc.calls || err == nil && got.Stage != Scaling {
				t.Fatalf("calls=%d stage=%v err=%v", s.calls, got.Stage, err)
			}
		})
	}
}

type powerSite struct {
	Site
	b       Binding
	err     error
	pending bool
	calls   int
}

func (s *powerSite) PowerPending(context.Context, approval.Target) (bool, bool, error) {
	return true, false, nil
}
func (s *powerSite) PowerBinding(context.Context, approval.Target) (Binding, error) {
	return s.b, s.err
}
func (s *powerSite) ResumePower(context.Context, Binding) (bool, error) {
	s.calls++
	return s.pending, nil
}

const powerRequestID = "power-request"

func TestPowerReadbackBeforeRegistration(t *testing.T) {
	const clusterID, infraID = "power-cluster", "power-infra"
	ref := approval.Target{UID: powerRequestID}
	for _, tc := range []struct {
		name    string
		change  func(*powerSite)
		calls   int
		success bool
	}{
		{"original claim", func(*powerSite) {}, 1, true},
		{"withdrawn", func(s *powerSite) { s.err = errChanged }, 0, false},
		{"deleting", func(s *powerSite) { s.b.Plan = nil }, 0, false},
		{"resized", func(s *powerSite) { s.b.Plan.Generation++ }, 0, false},
		{"other request", func(s *powerSite) { s.b.History.Target.UID = "other-request" }, 0, false},
		{"other lease", func(s *powerSite) { s.b.Lease.ClusterUID = "other-lease" }, 0, false},
		{"claim gone", func(s *powerSite) { s.pending = false }, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &powerSite{pending: true, b: Binding{
				Plan:    &approval.Plan{Target: ref, Generation: 1},
				History: registration.History{Target: ref, ClusterUID: clusterID, InfrastructureUID: infraID, Revision: "revision"},
			}}
			s.b.Lease.RequestUID = ref.UID
			s.b.Lease.ClusterUID = clusterID
			s.b.Lease.InfrastructureUID = infraID
			tc.change(s)
			got, err := (Engine{Site: s}).Advance(t.Context(), ref, 1)
			if s.calls != tc.calls || (err == nil) != tc.success || tc.success && (got.Stage != VerifyingCleanup || got.ClusterUID != clusterID || got.InfrastructureUID != infraID) {
				t.Fatalf("progress=%v err=%v calls=%d", got, err, s.calls)
			}
		})
	}
}

func TestPowerRefreshOnlyBeforeResume(t *testing.T) {
	s := &powerSite{err: errChanged}
	e := Engine{Site: s}
	_, err := e.resumePower(t.Context(), approval.Target{UID: powerRequestID}, 1)
	if err != errRefreshPublication || s.calls != 0 {
		t.Fatal("failed load must return to registration before dispatch")
	}
	s.err = nil
	_, err = e.resumePower(t.Context(), approval.Target{UID: powerRequestID}, 1)
	if err != errChanged || s.calls != 0 {
		t.Fatal("nil plan must not refresh or dispatch")
	}
}

type recoverySite struct {
	powerSite
	independent       context.Context
	gate              *gateway.Coordination
	prepared, resumed bool
}

func (s *recoverySite) PrepareRecovery(context.Context, Binding) (bool, error) {
	// A competing machine reconciliation must be able to enter independently.
	return gateway.Exclusive(s.independent, s.gate, func(context.Context) (bool, error) { s.prepared = true; return true, nil })
}
func (s *recoverySite) ResumePower(_ context.Context, live Binding) (bool, error) {
	_, err := gateway.Exclusive(s.independent, s.gate, func(context.Context) (bool, error) { return false, nil })
	s.resumed = s.prepared && err == gateway.ErrDenied && live.Plan == s.b.Plan
	return s.resumed, nil
}
func (s *recoverySite) PowerPending(context.Context, approval.Target) (bool, bool, error) {
	return false, true, nil
}

func TestRecoveryBeforeRegistration(t *testing.T) {
	ref := approval.Target{UID: powerRequestID}
	for _, stale := range []bool{false, true} {
		s := &recoverySite{gate: gateway.NewCoordination(gateway.Site{}), independent: t.Context()}
		s.b = Binding{Plan: &approval.Plan{Target: ref, Generation: 1}, History: registration.History{Target: ref, Revision: "current", ClusterUID: "recovery-cluster", InfrastructureUID: "recovery-infra"}}
		s.b.Lease.RequestUID, s.b.Lease.ClusterUID, s.b.Lease.InfrastructureUID = ref.UID, "recovery-cluster", "recovery-infra"
		if stale {
			s.b.Plan.Generation++
		}
		got, err := (Engine{Site: s, Coordination: s.gate}).Advance(t.Context(), ref, 1)
		if stale && (err == nil || s.prepared || s.resumed) || !stale && (err != nil || !s.resumed || got.Stage != VerifyingCleanup) {
			t.Fatal("recovery must recheck the original publication before independent probe and gated resume", stale, err)
		}
	}
}

func TestBusinessProbeOutsideCleanupTurn(t *testing.T) {
	for _, valid := range []bool{false, true} {
		s := &recoverySite{gate: gateway.NewCoordination(gateway.Site{}), independent: t.Context()}
		ref := approval.Target{UID: powerRequestID}
		b := Binding{Plan: &approval.Plan{Target: ref, Generation: 1}, History: registration.History{Target: ref, Revision: "current"}}
		s.b = b
		s.b.Plan = &approval.Plan{Target: ref, Generation: 1}
		if !valid {
			s.b.History.Revision = "changed"
		}
		e := Engine{Site: s, Coordination: s.gate}
		pending, err := e.resume(t.Context(), b)
		if !s.prepared || s.resumed != valid || pending != valid || (err == nil) != valid {
			t.Fatal("probe held the gate or recovery lost authorization", valid, pending, err)
		}
	}
}

func TestPublicObservationFailure(t *testing.T) {
	for _, cause := range []error{attestation.ErrBinding, attestation.ErrGuest, attestation.ErrPlatform, attestation.ErrGrant} {
		wrapped := fmt.Errorf("private identifier: %w: %w", cleanup.ErrUnknown, cause)
		if got := BlockedReason(wrapped); got != cause.Error() {
			t.Fatalf("unsafe observation reason %q", got)
		}
	}
	if got := BlockedReason(fmt.Errorf("private error")); got != "Unverified" {
		t.Fatalf("unexpected reason %q", got)
	}
}
