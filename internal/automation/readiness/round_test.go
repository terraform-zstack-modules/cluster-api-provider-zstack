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

package readiness

import (
	"context"
	"fmt"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/readiness/probe"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
)

func ready(workers int) cluster.WorkloadReport {
	r := cluster.WorkloadReport{ClusterUID: "cluster", Version: "v1.37.4", ObservedAt: time.Now(), Workers: workers, CNIReady: true, DNSReady: true}
	for i := 0; i <= workers; i++ {
		n := fmt.Sprintf("node-%d", i)
		r.Members = append(r.Members, cluster.MemberStatus{MachineName: n, MachineUID: types.UID(n), NodeUID: types.UID(n), ProviderID: n, NodeName: n, VMRunning: true, NodeReady: true, NodeRefVerified: true, ControlPlane: i == 0, WorkerEligible: i != 0})
	}
	return r
}
func TestRounds(t *testing.T) {
	ctx := t.Context()
	r := ready(2)
	m := Monitor{API: fake.NewClientBuilder().Build(), Namespace: "protected", MaxAge: time.Minute, Target: probe.Target{ClusterUID: r.ClusterUID, Version: r.Version, SystemUID: "workload"}, Observe: func(context.Context) (cluster.WorkloadReport, error) { return r, nil }}
	calls := 0
	var run runFunc = func(ctx context.Context, r cluster.WorkloadReport, id string, save func(probe.Receipt) error) (cluster.ProbeEvidence, error) {
		calls++
		pending, err := m.Query(ctx)
		if err != nil || pending.BusinessReady || pending.CleanupConfirmed || pending.Reason != "ProbeIncomplete" {
			t.Fatal("attempt not durable", pending)
		}
		if save(probe.Receipt{Name: "server-" + id, UID: "object"}) != nil {
			t.Fatal("lost receipt")
		}
		result := cluster.ProbePassed
		if r.Workers == 1 {
			result = cluster.ProbeDegraded
		}
		marker := "capz-" + id
		return cluster.ProbeEvidence{ClusterUID: r.ClusterUID, Version: r.Version, Round: id, StartedAt: time.Now(), FinishedAt: time.Now(), Members: r.ProbeMembers(), Cleaned: true, Result: result, Client: cluster.ProbeIdentity(r.Members[1]), Server: cluster.ProbeIdentity(r.Members[r.Workers]), PodIP: marker, ClusterIP: marker, DNS: marker}, nil
	}
	for range 2 {
		s, err := m.reconcile(ctx, run)
		if err != nil || !s.BusinessReady || !s.CleanupConfirmed || calls != 1 {
			t.Fatal("replay", s, err)
		}
	}
	h, _ := m.load(ctx)
	old, _ := m.load(ctx)
	checkPostBoot(t, m, h)
	h.Latest.FinishedAt = time.Now().Add(-2 * time.Minute)
	h.Latest.StartedAt = h.Latest.FinishedAt
	if h.save(ctx, m.API) != nil || old.save(ctx, m.API) == nil {
		t.Fatal("stale writer")
	}
	if s, err := m.Query(ctx); err != nil || s.BusinessReady || s.Reason != "ProbeExpired" {
		t.Fatal(s, err)
	}
	if s, err := m.reconcile(ctx, run); err != nil || !s.BusinessReady || calls != 2 {
		t.Fatal(s, err)
	}
	changes(t, m, &r, &calls, run)
	if s, err := m.round(ctx, true, run); err != ErrPending || s.CleanupConfirmed || calls != 5 {
		t.Fatal("reprobe bypassed pending cleanup", s, err)
	}
	m.Namespace = "after-maintenance"
	for range 2 {
		if got, err := m.round(ctx, true, run); err != nil || !got.BusinessReady || !got.CleanupConfirmed {
			t.Fatal("reprobe", got, err)
		}
	}
	if calls != 7 {
		t.Fatal("reused pre-maintenance result")
	}
}
func changes(t *testing.T, m Monitor, r *cluster.WorkloadReport, calls *int, run runFunc) {
	ctx := t.Context()
	r.Members[1].MachineUID = "replaced"
	if s, err := m.Query(ctx); err != nil || s.BusinessReady || s.Reason != cluster.ProbeChanged {
		t.Fatal(s, err)
	}
	if s, err := m.reconcile(ctx, run); err != nil || !s.BusinessReady || *calls != 3 {
		t.Fatal(s, err)
	}
	r.Members[1].NodeUID = "new-node"
	_, err := m.reconcile(ctx, func(context.Context, cluster.WorkloadReport, string, func(probe.Receipt) error) (cluster.ProbeEvidence, error) {
		return cluster.ProbeEvidence{}, ErrUnavailable
	})
	if s, _ := m.Query(ctx); err == nil || s.BusinessReady || s.Reason != "ProbeFailed" || !s.CleanupConfirmed {
		t.Fatal(s, err)
	}
	*r = ready(1)
	if s, err := m.reconcile(ctx, run); err != nil || s.BusinessReady || s.Reason != cluster.ProbeDegraded || *calls != 4 {
		t.Fatal(s, err)
	}
	*r = ready(2)
	_, err = m.reconcile(ctx, func(ctx context.Context, r cluster.WorkloadReport, id string, save func(probe.Receipt) error) (cluster.ProbeEvidence, error) {
		_, _ = run(ctx, r, id, save)
		return cluster.ProbeEvidence{}, nil
	})
	latest, _ := m.load(ctx)
	if err != ErrPending || len(latest.Receipts) != 1 || latest.Receipts[0].UID != "object" {
		t.Fatal("interrupted")
	}
	if s, err := m.reconcile(ctx, run); err != ErrPending || s.CleanupConfirmed || s.BusinessReady || *calls != 5 {
		t.Fatal(s, err)
	}
}

func checkPostBoot(t *testing.T, m Monitor, h *head) {
	t.Helper()
	ctx := t.Context()
	if s, until, err := m.QueryAfter(ctx, h.Latest.StartedAt.Add(-time.Nanosecond)); err != nil || !s.BusinessReady || !until.After(time.Now()) || until.After(h.Latest.FinishedAt.Add(m.MaxAge)) {
		t.Fatal("current post-boot probe lost", s, until, err)
	}
	if _, _, err := m.QueryAfter(ctx, h.Latest.StartedAt); err == nil {
		t.Fatal("reused a pre-boot probe")
	}

}

func TestPrepareAfterRequiresIndependentReadback(t *testing.T) {
	ctx := t.Context()
	r := ready(2)
	reads, runs := 0, 0
	m := Monitor{API: fake.NewClientBuilder().Build(), Namespace: "protected", MaxAge: time.Minute, Target: probe.Target{ClusterUID: r.ClusterUID, Version: r.Version, SystemUID: "site"}, Observe: func(context.Context) (cluster.WorkloadReport, error) { reads++; return r, nil }}
	boot := time.Now().Add(-time.Minute)
	run := func(_ context.Context, r cluster.WorkloadReport, id string, _ func(probe.Receipt) error) (cluster.ProbeEvidence, error) {
		runs++
		marker := "capz-" + id
		return cluster.ProbeEvidence{ClusterUID: r.ClusterUID, Version: r.Version, Round: id, StartedAt: time.Now(), FinishedAt: time.Now(), Members: r.ProbeMembers(), Cleaned: true, Result: cluster.ProbePassed, Client: cluster.ProbeIdentity(r.Members[1]), Server: cluster.ProbeIdentity(r.Members[2]), PodIP: marker, ClusterIP: marker, DNS: marker}, nil
	}
	if m.prepareAfter(ctx, time.Time{}, run) == nil || runs != 0 || reads != 0 {
		t.Fatal("missing recovery boundary")
	}
	for i := 1; i <= 2; i++ {
		if err := m.prepareAfter(ctx, boot, run); err != nil || reads != i || runs != 1 {
			t.Fatal("unexpected recovery preparation", reads, runs, err)
		}
	}
	if state, _, err := m.QueryAfter(ctx, boot); err != nil || !state.BusinessReady || reads != 3 {
		t.Fatal("missing independent readback", state, err)
	}
	r.Members[1].MachineUID = "replacement"
	if _, _, err := m.QueryAfter(ctx, boot); err == nil {
		t.Fatal("accepted changed membership")
	}
	if err := m.prepareAfter(ctx, boot, run); err != nil || runs != 2 {
		t.Fatal("changed membership needs a new probe", err)
	}
	h, err := m.load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	h.Latest.Cleaned = false
	if h.save(ctx, m.API) != nil || m.prepareAfter(ctx, boot, run) != ErrPending || runs != 2 {
		t.Fatal("unclean probe replayed")
	}
}
