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

package scale

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/types"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
)

func sample() journey {
	at := func(t int) time.Time { return time.Unix(int64(t), 0).UTC() }
	makeStage := func(g, n, t int) stage {
		s := stage{EndpointSHA256: strings.Repeat("a", 64)}
		s.Pool = delivery.PoolStatus{ObservedAt: at(t), ClusterUID: "cluster", PoolUID: "pool", Pool: "workers",
			ResourceVersion: fmt.Sprint(t), Phase: "Converged", Ready: new(int32(n)),
			Workers: delivery.Replicas{Desired: int64(n), Actual: new(int64(n)),
				Generation: int64(g), ObservedGeneration: new(int64(g))}}
		r := cluster.WorkloadReport{ClusterUID: s.Pool.ClusterUID, Workers: n, ObservedAt: at(t + 3),
			Version: "v1.37.4", DNSReady: true, CNIReady: true}
		for i := 0; i <= n; i++ {
			id := fmt.Sprint(i)
			r.Members = append(r.Members, cluster.MemberStatus{MachineName: "m" + id, NodeName: "n" + id,
				MachineUID: types.UID("m" + id), NodeUID: types.UID("n" + id), ProviderID: "vm" + id, ControlPlane: i == 0,
				VMRunning: true, NodeReady: true, NodeRefVerified: true, WorkerEligible: i > 0})
		}
		s.Report = r
		round := fmt.Sprintf("%032x", t)
		marker := "capz-" + round
		s.Probe = cluster.ProbeEvidence{ClusterUID: r.ClusterUID, Version: r.Version, Round: round, Members: r.ProbeMembers(),
			StartedAt: at(t + 1), FinishedAt: at(t + 2), Cleaned: true, Result: cluster.ProbePassed,
			Client: cluster.ProbeIdentity(r.Members[1]), Server: cluster.ProbeIdentity(r.Members[n]),
			DNS: marker, ClusterIP: marker, PodIP: marker}
		if n == 1 {
			s.Probe.Result = cluster.ProbeDegraded
		}
		return s
	}
	j := journey{Initial: makeStage(1, 2, 1), Expanded: makeStage(2, 3, 5), Final: makeStage(3, 1, 14),
		DeniedAt: at(9), CheckedAt: at(11), ReleasedAt: at(12), RetiredAt: at(13),
		Running: []string{"vm0", "vm1", "vm2", "vm3"}, Recycled: []string{"vm2", "vm3"},
		EgressFenced: true, NeverPull: true, NoPublicPulls: true, PDBRestored: true}
	j.BudgetUID = "budget"
	j.DeniedPodUID = "p2"
	j.Evictions = []eviction{
		{"m2", "n2", "p2", j.BudgetUID, at(12).Add(time.Millisecond)},
		{"m3", "n3", "p3", j.BudgetUID, at(12).Add(2 * time.Millisecond)},
	}
	j.Blocked = j.Final.Pool
	j.Blocked.ResourceVersion = "10"
	j.Blocked.ObservedAt = at(10)
	j.Blocked.Phase = "DrainBlocked"
	j.Blocked.Deleting = []delivery.DrainStatus{
		{Machine: "m2", MachineUID: "m2", Reason: "PodDisruptionBudgetBlocked", Action: "restore workload"}}
	return j
}

func TestScaleJourney(t *testing.T) {
	if !sample().valid() {
		t.Fatal("valid journey rejected")
	}
	for name, change := range map[string]func(*journey){
		"foreign budget":          func(j *journey) { j.Evictions[0].BudgetUID = "other" },
		"foreign denial":          func(j *journey) { j.DeniedPodUID = "p3" },
		"missing second eviction": func(j *journey) { j.Evictions = j.Evictions[:1] },
		"early eviction":          func(j *journey) { j.Evictions[1].AcceptedAt = j.DeniedAt },
		"unobserved block":        func(j *journey) { j.Blocked.Workers.ObservedGeneration = new(int64(2)) },
		"no revision":             func(j *journey) { j.Blocked.ResourceVersion = "" },
		"public pull":             func(j *journey) { j.NoPublicPulls = false },
		"unobserved scale":        func(j *journey) { j.Expanded.Pool.Workers.ObservedGeneration = new(int64(1)) },
		"premature deletion":      func(j *journey) { j.Running[2] = "other" },
		"unrelated drain":         func(j *journey) { j.Blocked.Deleting[0].MachineUID = "m1" },
		"missing denial":          func(j *journey) { j.Blocked.Deleting = nil },
		"late check":              func(j *journey) { j.CheckedAt = j.ReleasedAt },
		"wrong VM":                func(j *journey) { j.Recycled[0] = "vm1" },
		"wrong pool":              func(j *journey) { j.Final.Pool.PoolUID = "different" },
		"endpoint changed":        func(j *journey) { j.Final.EndpointSHA256 = strings.Repeat("f", 64) },
		"probe leak":              func(j *journey) { j.Final.Probe.Cleaned = false },
		"no DNS":                  func(j *journey) { j.Final.Probe.DNS = "" },
		"no cross-node probe":     func(j *journey) { j.Initial.Probe.Server = j.Initial.Probe.Client },
		"overclaim":               func(j *journey) { j.Final.Probe.Result = cluster.ProbePassed },
		"replaced control": func(j *journey) {
			j.Final.Report.Members[0].NodeUID = "replacement"
			j.Final.Probe.Members = j.Final.Report.ProbeMembers()
		},
	} {
		j := sample()
		change(&j)
		if j.valid() {
			t.Error(name)
		}
	}
}

// This remains a synthetic contract exercise. No fixture is an operator target.
func boundSample(platform contracts.Platform) (scaleTarget, journey) {
	const poolName = "demo-workers"
	uid := func(i int) types.UID { return types.UID(fmt.Sprintf("12345678-1234-4123-8123-%012d", i)) }
	vm := func(i int) string { return fmt.Sprintf("%032x", i+10) }
	id := func(i int) string { return "zstack://" + string(platform) + "/" + vm(i) }
	target := scaleTarget{ClusterUID: uid(1), PoolUID: uid(2), Pool: poolName, Platform: platform,
		Version: "v1.37.4", EndpointSHA256: strings.Repeat("b", 64), InitialProviderIDs: []string{id(1), id(2), id(0)}}
	j := sample()
	for _, s := range []*stage{&j.Initial, &j.Expanded, &j.Final} {
		s.Pool.ClusterUID, s.Pool.PoolUID, s.Pool.Pool = uid(1), uid(2), poolName
		s.EndpointSHA256 = strings.Repeat("b", 64)
		s.Report.ClusterUID, s.Probe.ClusterUID = uid(1), uid(1)
		for i := range s.Report.Members {
			m := &s.Report.Members[i]
			m.MachineUID, m.NodeUID = uid(10+i), uid(20+i)
			m.ProviderID, m.NodeName = id(i), "node-"+vm(i)
		}
		updateProbe(s)
	}
	j.Blocked.ClusterUID, j.Blocked.PoolUID, j.Blocked.Pool = uid(1), uid(2), poolName
	j.Blocked.Deleting[0].MachineUID = uid(12)
	j.BudgetUID, j.DeniedPodUID = uid(3), uid(4)
	for i := range j.Evictions {
		e := &j.Evictions[i]
		e.MachineUID, e.NodeUID, e.PodUID, e.BudgetUID = uid(12+i), uid(22+i), uid(4+i), uid(3)
	}
	j.Running = []string{id(0), id(1), id(2), id(3)}
	j.Recycled = []string{id(2), id(3)}
	return target, j
}

func updateProbe(s *stage) {
	s.Probe.Members = s.Report.ProbeMembers()
	s.Probe.Client = cluster.ProbeIdentity(s.Report.Members[1])
	s.Probe.Server = cluster.ProbeIdentity(s.Report.Members[s.Report.Workers])
}

func TestScaleTarget(t *testing.T) {
	encode := func(v any) []byte {
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	for _, platform := range []contracts.Platform{contracts.Cloud, contracts.ZSvirt} {
		target, j := boundSample(platform)
		if !checkScaleEvidence(encode(target), encode(j)) {
			t.Fatal("valid target rejected", platform)
		}
	}
	target, j := boundSample(contracts.Cloud)
	pin, record := encode(target), encode(j)
	if checkScaleEvidence(pin, encode(sample())) || checkScaleEvidence(nil, record) || checkScaleEvidence(record, record) {
		t.Fatal("accepted synthetic journey or absent independent target")
	}
	for name, change := range map[string]func(*scaleTarget){
		"foreign cluster":          func(x *scaleTarget) { x.ClusterUID = j.BudgetUID },
		"foreign pool":             func(x *scaleTarget) { x.PoolUID = j.BudgetUID },
		"pool alias":               func(x *scaleTarget) { x.Pool = "other-workers" },
		"wrong endpoint":           func(x *scaleTarget) { x.EndpointSHA256 = strings.Repeat("c", 64) },
		"wrong Kubernetes version": func(x *scaleTarget) { x.Version = "v1.37.3" },
		"wrong platform":           func(x *scaleTarget) { x.Platform = contracts.ZSvirt },
		"unknown platform":         func(x *scaleTarget) { x.Platform = "local" },
		"missing initial VM":       func(x *scaleTarget) { x.InitialProviderIDs = nil },
		"mixed initial VM":         func(x *scaleTarget) { x.InitialProviderIDs[0] = j.Running[3] },
		"duplicate initial VM":     func(x *scaleTarget) { x.InitialProviderIDs[0] = x.InitialProviderIDs[1] },
	} {
		bad, _ := boundSample(contracts.Cloud)
		change(&bad)
		if checkScaleEvidence(encode(bad), record) {
			t.Error(name)
		}
	}
	for name, change := range map[string]func(*cluster.MemberStatus){
		"cross-platform VM": func(m *cluster.MemberStatus) {
			m.ProviderID = strings.Replace(m.ProviderID, "cloud", "zsvirt", 1)
		},
		"zero VM": func(m *cluster.MemberStatus) {
			vm := strings.Repeat("0", 32)
			m.NodeName = "node-" + vm
			m.ProviderID = "zstack://cloud/" + vm
		},
		"noncanonical VM":  func(m *cluster.MemberStatus) { m.ProviderID = strings.ToUpper(m.ProviderID) },
		"unrelated node":   func(m *cluster.MemberStatus) { m.NodeName = "node-foreign" },
		"fake machine UID": func(m *cluster.MemberStatus) { m.MachineUID = "not-a-uid" },
		"fake node UID":    func(m *cluster.MemberStatus) { m.NodeUID = "not-a-uid" },
	} {
		_, bad := boundSample(contracts.Cloud)
		added := &bad.Expanded.Report.Members[3]
		change(added)
		updateProbe(&bad.Expanded)
		bad.Running[3], bad.Recycled[1] = added.ProviderID, added.ProviderID
		bad.Evictions[1].MachineUID, bad.Evictions[1].NodeUID = added.MachineUID, added.NodeUID
		if !bad.valid() {
			t.Fatal("negative fixture must be internally consistent", name)
		}
		if checkScaleEvidence(pin, encode(bad)) {
			t.Error(name)
		}
	}
	for _, extra := range []string{`"Platform":"cloud"`, `"Untrusted":true`} {
		inject := func(b []byte) []byte { return []byte("{" + extra + "," + string(b[1:])) }
		if checkScaleEvidence(inject(pin), record) || checkScaleEvidence(pin, inject(record)) {
			t.Fatal("accepted extra JSON fields")
		}
	}
}
