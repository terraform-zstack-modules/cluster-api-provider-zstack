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

package delivery

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
)

const statusUID = "cluster"
const cpNode = "control"

func healthy(now time.Time) cluster.WorkloadReport {
	r := cluster.WorkloadReport{ClusterUID: statusUID, Version: "v1.37.4", ObservedAt: now, Workers: 2, CNIReady: true, DNSReady: true}
	for _, name := range []string{cpNode, "worker-one", "worker-two"} {
		r.Members = append(r.Members, cluster.MemberStatus{MachineName: name, NodeName: name, NodeUID: types.UID(name), MachineUID: types.UID(name),
			ProviderID: "id-" + name, ControlPlane: name == cpNode, WorkerEligible: name != cpNode, VMRunning: true, NodeReady: true, NodeRefVerified: true})
	}
	return r
}

func evidence(r cluster.WorkloadReport, start time.Time, id byte) cluster.ProbeEvidence {
	round := strings.Repeat(string(id), 32)
	token := "capz-" + round
	return cluster.ProbeEvidence{ClusterUID: r.ClusterUID, Version: r.Version, Members: r.ProbeMembers(), StartedAt: start,
		FinishedAt: start.Add(time.Second), Round: round, Client: cluster.ProbeIdentity(r.Members[1]), Server: cluster.ProbeIdentity(r.Members[2]),
		PodIP: token, ClusterIP: token, DNS: token, Result: cluster.ProbePassed, Cleaned: true}
}

func TestStatusLatest(t *testing.T) {
	now := time.Now()
	r := healthy(now)
	check := func(want string, items ...cluster.ProbeEvidence) {
		t.Helper()
		s := Status{Report: r}
		s.evaluate(items, now, time.Minute)
		if s.ProbeReason != want || s.BusinessReady != (want == cluster.ProbePassed) || s.BusinessReady != (len(s.Blockers) == 0) {
			t.Fatalf("expected %s, got %s ready %v", want, s.ProbeReason, s.BusinessReady)
		}
	}
	a := evidence(r, now.Add(-time.Minute), 'a')
	check("ProbeMissing")
	check(cluster.ProbePassed, a)
	r.Members[1].NodeUID = "new-worker"
	check(cluster.ProbeChanged, a)
	b := evidence(r, now.Add(-20*time.Second), 'b')
	check(cluster.ProbePassed, b, a)
	fail := evidence(r, now.Add(-10*time.Second), 'c')
	fail.Result = "Rejected"
	check("ProbeFailed", fail, a, b)
	fail.FinishedAt = time.Time{}
	check("ProbeIncomplete", fail, b)
	check("ProbeLogInvalid", fail, b, cluster.ProbeEvidence{})
	check("ProbeExpired", evidence(r, now.Add(-time.Hour), 'd'))
	r.ClusterUID = "new-cluster"
	check(cluster.ProbeChanged, b)
	r.ClusterUID = b.ClusterUID
	r.DNSReady = false
	check(cluster.ProbeChanged, b)
}

func TestStatusDiagnosis(t *testing.T) {
	for reason, stage := range map[string]string{"NetworkPreflightFailed": "Network", "WaitingForBootstrap": "Bootstrap",
		"PermissionDenied": accessStage, "ImageNotFound": "Image", "BindingConflict": identityStage, "secret-message": "Provisioning"} {
		var s Status
		s.condition("machine", 1, []metav1.Condition{{Type: "Ready", ObservedGeneration: 1, Reason: reason, Message: "secret-message"}})
		data, err := json.Marshal(s)
		if err != nil || strings.Contains(string(data), "secret-message") || len(s.Blockers) != 1 || s.Blockers[0].Object != "machine" ||
			s.Blockers[0].Action == "" || s.Blockers[0].Stage != stage {
			t.Fatal(stage)
		}
	}
}

func TestWatchRelist(t *testing.T) {
	events := make(chan watch.Event, 2)
	events <- watch.Event{Type: watch.Modified, Object: &metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{Generation: 1}}}
	events <- watch.Event{Type: watch.Error, Object: &metav1.Status{Code: 410}}
	close(events)
	var reads int64
	var result Status
	read := func(context.Context) (Status, error) {
		reads++
		return Status{Generation: 10 + reads, ClusterUID: statusUID}, nil
	}
	publish := func(s Status) { result = s }
	if Follow(t.Context(), events, read, publish) != nil || reads != 3 || result.Generation != 13 {
		t.Fatal("missed expiration")
	}
	if Follow(t.Context(), events, read, publish) != nil || reads != 5 || result.Generation != 15 {
		t.Fatal("missed disconnect")
	}
	count := int64(4)
	err := Follow(t.Context(), events, func(context.Context) (Status, error) {
		count--
		return Status{ClusterUID: statusUID, Workers: Replicas{Generation: count}}, nil
	}, publish)
	if err != ErrObservation || result.ClusterUID != "" {
		t.Fatal("accepted stale generation")
	}
}

func TestLatencySamples(t *testing.T) {
	start := time.Now()
	var events []ActionEvent
	for i := 1; i <= 20; i++ {
		events = append(events, ActionEvent{ClusterUID: statusUID, OperationID: fmt.Sprint(i), Comparable: true, CompletedAt: start,
			VisibleAt: start.Add(time.Duration(41+i) * time.Second)})
	}
	duplicate := events[0]
	duplicate.VisibleAt = start.Add(time.Hour)
	missing := ActionEvent{ClusterUID: statusUID, OperationID: "missing", CompletedAt: start}
	skewed := ActionEvent{ClusterUID: statusUID, OperationID: "skew", CompletedAt: start, VisibleAt: start.Add(-time.Second)}
	report, err := Summarize(statusUID, append(events, duplicate, missing, skewed))
	if err != nil || len(report.Samples) != 22 || report.Valid != 20 || report.Over60 != 1 || report.Incomparable != 1 ||
		report.Missing != 1 || report.P95Seconds == nil || *report.P95Seconds != 60 {
		t.Fatalf("invalid distribution %+v", report)
	}
	for _, s := range report.Samples {
		if s.State == "Missing" && s.DelaySeconds != nil {
			t.Fatal("missing latency filled")
		}
	}
	if _, err := Summarize("replaced", events); err == nil {
		t.Fatal("foreign sample")
	}
}
