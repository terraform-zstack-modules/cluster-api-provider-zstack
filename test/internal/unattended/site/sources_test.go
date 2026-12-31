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

package site

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	g "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	u "github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/unattended"
)

func TestSourceTaskBinding(t *testing.T) {
	stamp := time.Date(2026, 12, 8, 7, 29, 25, 0, time.UTC)
	r := ActionReceipt{Action: g.StartVM, Operation: "power", Task: "33333333333333333333333333333333", VM: "44444444444444444444444444444444", Account: "55555555555555555555555555555555", Version: "13", VisibleAt: stamp.Add(time.Second)}
	a := NativeAudit{ID: 1, APIName: apiNames[r.Action], VM: r.VM, Request: r.Task, Account: r.Account, CreateTime: stamp.UnixMilli() + 125, Duration: 7091, Success: true}
	scope := testScope(virtPlatform, r.Account, r.Account)
	clock := u.Digest([]byte("authority"))
	state := nativeVM{UUID: r.VM, State: runningState, Date: "Dec 8, 2026 3:29:25 PM"}
	n := nativeRead{Before: state, After: state, Audits: []NativeAudit{a}}
	if _, err := n.bounds(r, clock, 480, scope); err != nil {
		t.Fatal(err)
	}
	other := n
	other.Audits = []NativeAudit{a}
	other.Audits[0].Account = "66666666666666666666666666666666"
	approved := testScope(cloudPlatform, r.Account, other.Audits[0].Account)
	if _, err := other.bounds(r, clock, 480, approved); err != nil {
		t.Fatal(err)
	}
	if _, err := n.bounds(r, clock, 480, approved); err == nil {
		t.Fatal("parent account acted instead of approved operator")
	}
	n.After.State = "destroyed"
	if _, err := n.bounds(r, clock, 480, scope); err == nil {
		t.Fatal("drift")
	}
	n.After = state
	n.Audits = append(n.Audits, a)
	if _, err := n.bounds(r, clock, 480, scope); err == nil {
		t.Fatal("duplicate")
	}
	n.Audits[1].Request = r.VM
	if _, err := n.bounds(r, clock, 480, scope); err == nil {
		t.Fatal("write within same second")
	}
}

func TestGatewayReadback(t *testing.T) {
	row := u.Attempt{Cold: time.Now().UTC(), Until: time.Now().UTC().Add(time.Minute)}
	var b bytes.Buffer
	for i, method := range []string{"Issue", "Activate", "Dispatch", "ExitReadback", "Execute", "Revoke", "Inspect"} {
		if err := json.NewEncoder(&b).Encode(gatewayEvent{At: row.Cold.Add(time.Duration(i) * time.Second), Method: method, RefSHA256: u.Digest([]byte("session"))[7:], Allowed: true}); err != nil {
			t.Fatal(err)
		}
		if _, err := sessions(b.Bytes(), row); (err == nil) != (i == 6) {
			t.Fatal("incomplete accepted")
		}
	}
	if _, err := sessions(bytes.ReplaceAll(b.Bytes(), []byte("ExitReadback"), []byte("Unknown")), row); err == nil {
		t.Fatal("unverified session")
	}
}

type latest struct {
	client.WithWatch
	cm core.ConfigMap
}

func (l *latest) Get(_ context.Context, k client.ObjectKey, obj client.Object, _ ...client.GetOption) error {
	if k != client.ObjectKeyFromObject(&l.cm) {
		return ErrChanged
	}
	l.cm.DeepCopyInto(obj.(*core.ConfigMap))
	return nil
}

func TestLatestWorkload(t *testing.T) {
	o := observerDirs(t)
	now := time.Now().UTC()
	view := cluster.WorkloadReport{ClusterUID: testCluster, Version: testVersion, Workers: 2, CNIReady: true, DNSReady: true, ObservedAt: now}
	for i := range 3 {
		member := cluster.MemberStatus{NodeReady: true, VMRunning: true, NodeRefVerified: true, WorkerEligible: i != 0, ControlPlane: i == 0}
		member.NodeName = fmt.Sprintf("node-%d", i)
		member.MachineName = fmt.Sprintf("machine-%d", i)
		member.NodeUID = types.UID(member.NodeName)
		member.MachineUID = types.UID(member.MachineName)
		member.ProviderID = fmt.Sprintf("instance-%d", i)
		view.Members = append(view.Members, member)
	}
	data, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	pin := u.Digest(data)
	if publish(o.source, pin[7:], data) != nil {
		t.Fatal("report")
	}
	const ns = "probe-reader"
	l := &latest{cm: core.ConfigMap{ObjectMeta: meta.ObjectMeta{Namespace: ns, Name: fmt.Sprintf("probe-%x", sha256.Sum256([]byte(testCluster))), UID: sampleID, ResourceVersion: "100"}, Data: map[string]string{}}}
	run := observationRun{observer: o, api: l, probeJournal: ns}
	run.boot.Spec.KubernetesVersion = testVersion
	var proof Observation
	proof.SystemUID = "workload-system"
	proof.Origin = pin
	proof.Actual.Cluster = testCluster
	proof.Actual.Workers = 2
	round := "11111111222222223333333344444444"
	marker := "capz-" + round
	result := cluster.ProbeEvidence{ClusterUID: testCluster, Version: testVersion, Round: round, StartedAt: now.Add(-time.Second), FinishedAt: now, Cleaned: true, Result: cluster.ProbePassed, Members: view.ProbeMembers(), Client: cluster.ProbeIdentity(view.Members[1]), Server: cluster.ProbeIdentity(view.Members[2]), PodIP: marker, ClusterIP: marker, DNS: marker}
	for i := range 3 {
		raw, err := json.Marshal(map[string]any{"Latest": result, "System": proof.SystemUID})
		if err != nil {
			t.Fatal(err)
		}
		l.cm.Data["attempt"] = string(raw)
		if err := run.readProbe(t.Context(), proof); (err == nil) != (i == 0) {
			t.Fatalf("round %d: %v", i, err)
		}
		if i == 1 {
			result.Cleaned = false
			run.probes = nil
		}
	}
}

func TestMissingSourcePins(t *testing.T) {
	r := observationRun{actions: map[string]ActionReceipt{}}
	for i := range 16 {
		r.actions[fmt.Sprint(i)] = ActionReceipt{}
	}
	if _, err := r.pairs(u.Plan{}, u.Attempt{}, nil, true); err == nil {
		t.Fatal("unknown authority")
	}
	if _, err := r.offset(u.Attempt{}); err == nil {
		t.Fatal("empty clock")
	}
	if r.readProbe(t.Context(), Observation{}) == nil {
		t.Fatal("missing workload pin")
	}
}

func TestReaderSequence(t *testing.T) {
	events := make([]delivery.AccessEvent, 0, 5)
	for _, id := range []string{"other", "service", "service", "applicant", "applicant"} {
		events = append(events, delivery.AccessEvent{ID: id, Principal: u.Digest([]byte(id)), Time: time.Now().UTC()})
	}
	owner := events[4].Principal
	if !accessSequence(events, owner) {
		t.Fatal("original")
	}
	for i := range events {
		modified := append([]delivery.AccessEvent(nil), events...)
		modified[i].Principal = events[(i+2)%5].Principal
		if accessSequence(modified, owner) {
			t.Fatal("other principal")
		}
	}
	events[0].Principal = ""
	if !accessSequence(events, owner) {
		t.Fatal("pre-broker denial")
	}
	events[3].ID = events[1].ID
	if accessSequence(events, owner) {
		t.Fatal("ID reuse")
	}
}

func TestUndispatchedGatewayAttempts(t *testing.T) {
	now := time.Now().UTC()
	row := u.Attempt{Cold: now, Until: now.Add(time.Minute)}
	seq := func(ref string, offset int, steps ...string) []byte {
		var b bytes.Buffer
		for i, method := range steps {
			allow := method[0] != '!'
			if !allow {
				method = method[1:]
			}
			if json.NewEncoder(&b).Encode(gatewayEvent{At: now.Add(time.Duration(offset+i) * time.Second), Method: method, RefSHA256: u.Digest([]byte(ref))[7:], Allowed: allow}) != nil {
				t.Fatal("audit")
			}
		}
		return b.Bytes()
	}
	full := seq("full", 10, "Issue", "Activate", "Dispatch", "ExitReadback", "Execute", "Revoke", "Inspect")
	denied := seq("denied", 0, "!Issue", "Revoke", "Inspect")
	revoked := seq("unused", 20, "Issue", "Revoke", "Inspect")
	failed := seq("execute", 30, "Issue", "Activate", "!Execute", "Revoke", "Inspect")
	abandoned := seq("abandoned", 35, "Issue", "Activate", "Abandon", "Revoke", "Inspect")
	valid := bytes.Join([][]byte{denied, full, revoked, failed, abandoned}, nil)
	audit, err := sessions(valid, row)
	if err != nil || audit.Dispatched != 1 || audit.DeniedIssue != 1 || audit.Unactivated != 1 || audit.DeniedExecute != 1 || audit.Abandoned != 1 || len(audit.Events) != 23 {
		t.Fatal("counts", err)
	}
	events := []u.Event{{Action: "Grant", At: now.Add(10 * time.Second)}, {Action: "Revoke", At: now.Add(15 * time.Second)}}
	if !audit.matches(events) {
		t.Fatal("dispatch times")
	}
	events[1].At = now.Add(21 * time.Second)
	if audit.matches(events) {
		t.Fatal("used unactivated ref")
	}
	for _, extra := range [][]byte{
		seq("bad", 40, "Issue", "Activate", "Revoke", "Inspect"),
		seq("bad", 40, "Issue", "Activate", "!Abandon", "Revoke", "Inspect"),
		seq("bad", 40, "Issue", "Activate", "Dispatch", "Abandon", "Revoke", "Inspect"),
		seq("bad", 40, "Issue", "Activate", "Abandon", "!Revoke", "Inspect"),
		seq("bad", 40, "Issue", "Activate", "Abandon", "Revoke"),
		seq("bad", 40, "Issue", "Activate", "Abandon", "Revoke", "!Inspect"),
		seq("bad", 40, "Issue", "Activate", "Dispatch", "!Execute", "Revoke", "Inspect"),
		seq("bad", 40, "Issue", "Activate", "Dispatch", "ExitReadback", "!Execute", "Revoke", "Inspect"),
		seq("bad", 40, "!Issue", "Inspect"), seq("bad", 40, "Issue", "Revoke", "!Inspect"),
		seq("bad", 40, "!Issue", "!Revoke", "Inspect"),
		bytes.ReplaceAll(denied, []byte(`,"Allowed":false`), nil),
		bytes.ReplaceAll(denied, []byte(`"Allowed":false`), []byte(`"Allowed":null`)),
		seq("bad", 40, "Issue", "Activate", "!Execute", "Revoke"), full,
	} {
		if _, e := sessions(bytes.Join([][]byte{full, extra}, nil), row); e == nil {
			t.Fatal("invalid branch")
		}
	}
	if _, e := sessions(denied, row); e == nil {
		t.Fatal("no dispatch")
	}
}
