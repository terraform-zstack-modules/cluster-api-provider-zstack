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

package capacity

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/types"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

const (
	confirmed = "Confirmed"

	everyAction = "EveryAction"
	reportOnly  = "ReportOnly"

	normal       = "Normal"
	throttled    = "Throttled"
	fault        = "Fault"
	passed       = "Passed"
	failed       = "Failed"
	unsigned     = "NotSigned"
	insufficient = "Insufficient"
)

type limit struct {
	Mode           string
	ApprovalSHA256 string
}

type action struct {
	ClusterUID, VMUUID, ID, Kind, Class string
	EnqueuedAt, StartedAt, CompletedAt  time.Time
	Comparable                          bool
}

type notice struct {
	ClusterUID, ID, MachineUID, Phase string
	VisibleAt                         time.Time
	Comparable                        bool
}

type latency struct {
	Valid, Over60, Missing, Incomparable int
	P95Seconds                           *float64
	P95, PerAction, Outcome              string
	QueueNanos                           peak
	Samples                              map[string][]delivery.Sample
}

func (a action) valid(t target) bool {
	if a.Class != normal && a.Class != throttled && a.Class != fault {
		return false
	}
	return !a.EnqueuedAt.Before(t.From) && !a.StartedAt.Before(a.EnqueuedAt) && !a.StartedAt.After(t.Until) &&
		(a.CompletedAt.IsZero() || !a.CompletedAt.Before(t.From) && !a.CompletedAt.After(t.Until))
}

func (m member) operation(kind string) string {
	if kind == create {
		return m.CreateID
	}
	if kind == retire {
		return vm.RetireOperation(contracts.Operation{ID: m.CreateID}).ID
	}
	return ""
}

// Addresses may be released and reused across rounds. Stable identities may not.
func (e evidence) bindings() (map[string]member, bool) {
	out := map[string]member{}
	ids := map[string]bool{e.Site.A: true, e.Site.B: true, e.Site.Edge.NamespaceUID: true, e.Site.Edge.BootID: true}
	for _, m := range slices.Concat(e.Expanded.A, e.Expanded.B, e.Additional) {
		if m.ClusterUID != e.Site.A && m.ClusterUID != e.Site.B || !uid(m.MachineUID) || !uid(m.NodeUID) ||
			!uuid(m.VMUUID) || !uuid(m.RootUUID) || !uuid(m.CreateID) {
			return nil, false
		}
		for _, key := range []string{m.MachineUID, m.NodeUID, m.VMUUID, m.RootUUID, m.CreateID} {
			if ids[key] {
				return nil, false
			}
			ids[key] = true
		}
		out[m.VMUUID] = m
	}
	for _, m := range e.Additional {
		if m.Role != worker || !address(m.Address) {
			return nil, false
		}
	}
	return out, true
}

func (e evidence) traced(a action, m member) bool {
	if m.VMUUID == "" || a.ClusterUID != m.ClusterUID || a.ID == "" || a.ID != m.operation(a.Kind) {
		return false
	}
	// Unknown completion cannot establish that an action predates the isolation window.
	if !a.CompletedAt.IsZero() && a.CompletedAt.Before(e.Initial.At) {
		if a.Kind == retire {
			return slices.Contains(e.Additional, m)
		}
		return slices.Contains(e.Initial.A, m) || slices.Contains(e.Initial.B, m) || slices.Contains(e.Additional, m)
	}
	if a.EnqueuedAt.After(e.Final.At) {
		if a.Kind == create {
			return slices.Contains(e.Additional, m)
		}
		return slices.Contains(e.Final.A, m) || slices.Contains(e.Final.B, m) || slices.Contains(e.Additional, m)
	}
	return !a.CompletedAt.IsZero() && slices.ContainsFunc(e.Writes, func(w mutation) bool { return w.OperationID == a.ID })
}

func (n notice) matches(a action, m member) bool {
	if n.ClusterUID != a.ClusterUID || n.MachineUID != m.MachineUID {
		return false
	}
	return a.Kind == create && n.Phase == confirmed || a.Kind == retire && n.Phase == "Recycled"
}

type groupKey struct{ cluster, class string }

func pairs(t target, e evidence) (map[groupKey][]delivery.ActionEvent, peak, bool) {
	groups := map[groupKey][]delivery.ActionEvent{}
	ops := map[string]action{}
	var q peak
	bindings, valid := e.bindings()
	if !valid {
		return nil, q, false
	}
	for _, a := range e.Actions {
		old, found := ops[a.ID]
		if !a.valid(t) || !e.traced(a, bindings[a.VMUUID]) || found && old != a {
			return nil, q, false
		}
		ops[a.ID] = a
		k := groupKey{a.ClusterUID, a.Class}
		q.record(a.StartedAt.Sub(a.EnqueuedAt).Nanoseconds(), a.StartedAt)
		ok := a.Comparable && !a.CompletedAt.Before(a.StartedAt)
		groups[k] = append(groups[k], delivery.ActionEvent{ClusterUID: types.UID(k.cluster), OperationID: a.ID,
			CompletedAt: a.CompletedAt, Comparable: ok})
	}
	for _, m := range e.Additional {
		up, created := ops[m.CreateID]
		down, retired := ops[m.operation(retire)]
		if !created || !retired || up.CompletedAt.IsZero() || down.EnqueuedAt.Before(up.CompletedAt) ||
			up.CompletedAt.Before(e.Initial.At) != down.EnqueuedAt.Before(e.Initial.At) {
			return nil, q, false
		}
	}
	for _, n := range e.Notices {
		a, found := ops[n.ID]
		if !found || !n.matches(a, bindings[a.VMUUID]) || n.VisibleAt.Before(t.From) || n.VisibleAt.After(t.Until) {
			return nil, q, false
		}
		k := groupKey{n.ClusterUID, a.Class}
		groups[k] = append(groups[k], delivery.ActionEvent{ClusterUID: types.UID(k.cluster), OperationID: n.ID,
			VisibleAt: n.VisibleAt, Comparable: n.Comparable})
	}
	return groups, q, true
}

func measure(t target, e evidence) (latency, bool) {
	groups, q, ok := pairs(t, e)
	if !ok {
		return latency{}, false
	}
	l := latency{QueueNanos: q, Samples: map[string][]delivery.Sample{}}
	for k, events := range groups {
		s, err := delivery.Summarize(types.UID(k.cluster), events)
		if err != nil {
			return latency{}, false
		}
		l.Samples[k.class] = append(l.Samples[k.class], s.Samples...)
		if k.class == normal {
			l.Valid += s.Valid
			l.Over60 += s.Over60
			l.Missing += s.Missing
			l.Incomparable += s.Incomparable
		}
	}
	for _, rows := range l.Samples {
		slices.SortFunc(rows, func(a, b delivery.Sample) int { return strings.Compare(a.Key, b.Key) })
	}
	valid := l.decide(t.Rule)
	return l, valid
}

func (l *latency) decide(rule *limit) bool {
	delays := make([]float64, 0, l.Valid)
	for _, s := range l.Samples[normal] {
		if s.DelaySeconds != nil {
			delays = append(delays, *s.DelaySeconds)
		}
	}
	slices.Sort(delays)
	l.P95 = insufficient
	if l.Valid > 0 {
		l.P95Seconds = &delays[(95*l.Valid+99)/100-1]
	}
	if l.Valid >= 20 {
		l.P95 = passed
		if *l.P95Seconds > 60 {
			l.P95 = failed
		}
	}
	l.PerAction = unsigned
	if rule != nil {
		digest := rule.ApprovalSHA256
		if len(digest) != 64 || !uuidPattern.MatchString(digest[:32]) || !uuidPattern.MatchString(digest[32:]) ||
			digest == strings.Repeat("0", 64) {
			return false
		}
		l.PerAction = reportOnly
		if rule.Mode != everyAction && rule.Mode != reportOnly {
			return false
		}
		if rule.Mode == everyAction {
			l.PerAction = passed
			if l.Missing+l.Incomparable > 0 || l.Valid == 0 {
				l.PerAction = insufficient
			}
			if l.Over60 > 0 {
				l.PerAction = failed
			}
		}
	}
	l.Outcome = passed
	switch {
	case l.PerAction == failed || l.P95 == failed:
		l.Outcome = failed
	case l.P95 == insufficient || l.Missing+l.Incomparable > 0:
		l.Outcome = insufficient
	case l.PerAction == unsigned:
		l.Outcome = unsigned
	}
	return true
}

func object(n int) string { return fmt.Sprintf("08000000-0000-4000-8000-%012x", n) }

func id(n int) string { return fmt.Sprintf("%032x", n) }

func members(cluster string, base int) []member {
	out := make([]member, 0, 4)
	for i := range 4 {
		role := worker
		if i == 0 {
			role = control
		}
		k := base + i
		out = append(out, member{cluster, object(k), object(k + 100), id(k), id(k + 100),
			fmt.Sprintf("10.0.0.%d", k), role, id(1000 + k)})
	}
	return out
}

func synthetic(platform contracts.Platform) (target, evidence) {
	hash := func(i int) string { return fmt.Sprintf("sha256:%064x", i) }
	edgeRecord := edge{platform, "conn", "project", "1.2.3.4", "EdgeKVM", hash(1), hash(2),
		"Ready", object(4), object(1), hash(3)}
	site := scope{CandidateDigest: hash(4), Edge: edgeRecord, A: object(2), B: object(3),
		VCPU: 2, MemoryBytes: 4 << 30, DiskBytes: 40 << 30}
	site.ScopeA = clusterScope{"team-a", edgeRecord.ConnectionID, edgeRecord.Project, id(11), id(12),
		"fa", "la", "ra", "10.0.0.4", 6443}
	site.ScopeB = clusterScope{"team-b", edgeRecord.ConnectionID, edgeRecord.Project, id(11), id(12),
		"fb", "lb", "rb", "10.0.0.5", 6443}
	a, b := members(site.A, 10), members(site.B, 20)[:3]
	at := func(i int) time.Time { return time.Unix(int64(1760000000+i), 0).UTC() }
	stage := func(sec, n int) snapshot {
		return snapshot{at(sec), site.Edge.NamespaceUID, site.Edge.BootID, n, 2,
			slices.Clone(a[:n+1]), slices.Clone(b), true, true, site.ScopeA, site.ScopeB}
	}
	t := target{site, a[:3], b, 5, at(-3000), at(500), nil}
	e := evidence{Site: site, Initial: stage(0, 2), Expanded: stage(20, 3), Final: stage(40, 1),
		Up: at(10), Down: at(30), AuditStart: at(-1), AuditEnd: at(41)}
	for i := 0; i <= 40; i += 5 {
		cpu, ram, disk, oom := int64(100+i), int64(1<<30), int64(2<<30), int64(0)
		e.Loads = append(e.Loads, load{at(i), site.Edge.NamespaceUID, site.Edge.BootID, &cpu, &ram, &disk, &oom, new(int64)})
	}
	add := func(m member, sec int, kind string, main bool) {
		op := m.operation(kind)
		if main {
			e.Writes = append(e.Writes, mutation{at(sec), m.ClusterUID, m.VMUUID, op, kind})
		}
		phase := confirmed
		if kind == retire {
			phase = "Recycled"
		}
		e.Actions = append(e.Actions, action{m.ClusterUID, m.VMUUID, op, kind, normal,
			at(sec - 2), at(sec - 1), at(sec), true})
		e.Notices = append(e.Notices, notice{m.ClusterUID, op, m.MachineUID, phase, at(sec + 60), true})
	}
	add(a[3], 14, create, true)
	add(a[3], 32, retire, true)
	add(a[2], 36, retire, true)
	add(b[1], -2500, create, false)
	for i := range 8 {
		m := members(site.A, 40+i)[1]
		e.Additional = append(e.Additional, m)
		add(m, -2000+200*i, create, false)
		add(m, -1900+200*i, retire, false)
	}
	return t, e
}

func TestLatency(t *testing.T) {
	for _, platform := range []contracts.Platform{contracts.Cloud, contracts.ZSvirt} {
		source, e := synthetic(platform)
		run := func(want string, count int) latency {
			t.Helper()
			r, ok := evaluate(source, e, platform)
			if !ok || r.Latency.Outcome != want || r.Latency.Valid != count {
				t.Fatalf("unexpected %s verdict or count", platform)
			}
			return r.Latency
		}
		l := run(unsigned, 20)
		if l.P95 != passed || *l.P95Seconds != 60 || l.Over60 != 0 || l.PerAction != unsigned {
			t.Fatal("threshold or product decision")
		}
		source.Rule = &limit{everyAction, strings.Repeat("a", 64)}
		run(passed, 20)
		e.Notices[0].VisibleAt = e.Notices[0].VisibleAt.Add(time.Nanosecond)
		l = run(failed, 20)
		if l.P95 != passed || l.PerAction != failed || l.Over60 != 1 {
			t.Fatal("hard limit hidden by p95")
		}
		source.Rule.Mode = reportOnly
		run(passed, 20)
		e.Notices[1].VisibleAt = e.Notices[1].VisibleAt.Add(time.Second)
		if run(failed, 20).P95 != failed {
			t.Fatal("p95 failed")
		}
		e.Notices[1].VisibleAt = e.Notices[1].VisibleAt.Add(-time.Second)
		e.Notices = append(e.Notices, e.Notices[1])
		e.Actions = append(e.Actions, e.Actions[1])
		run(passed, 20)
		e.Actions[19].Class = throttled
		if len(run(insufficient, 19).Samples[throttled]) != 1 {
			t.Fatal("throttling mixed with normal traffic")
		}
		e.Actions[19].Class = fault
		if len(run(insufficient, 19).Samples[fault]) != 1 {
			t.Fatal("fault mixed with normal traffic")
		}
		e.Actions[19].Class = normal
		e.Notices = e.Notices[:19]
		e.Notices[18].Comparable = false
		e.Notices[17].VisibleAt = e.Actions[17].CompletedAt.Add(-time.Second)
		l = run(insufficient, 17)
		if l.Missing != 1 || l.Incomparable != 2 {
			t.Fatal("missing or conflicting timestamps counted")
		}
	}
}

func TestFleetRejects(t *testing.T) {
	cases := map[string]func(*target, *evidence){
		"noncanonical version": func(s *target, e *evidence) {
			e.Site.Edge.ServerVersion = "05.5.22.430"
			s.Site = e.Site
		},
		"boot":                 func(_ *target, e *evidence) { e.Final.BootID = object(9) },
		"endpoint":             func(_ *target, e *evidence) { e.Expanded.ScopeB.FrontendID = "other" },
		"image":                func(_ *target, e *evidence) { e.Site.Edge.SourceDigest = e.Site.Edge.BundleDigest },
		"candidate":            func(_ *target, e *evidence) { e.Site.CandidateDigest = "" },
		"missing completion":   func(_ *target, e *evidence) { e.Actions[3].CompletedAt = time.Time{} },
		"maintenance":          func(_ *target, e *evidence) { e.Actions[3].Kind = "Start" },
		"duplicate additional": func(_ *target, e *evidence) { e.Additional[1] = e.Additional[0] },
		"foreign status":       func(_ *target, e *evidence) { e.Notices[1].MachineUID = object(11) },
		"not visible":          func(_ *target, e *evidence) { e.Notices[1].Phase = "Polling" },
		"alias endpoint":       func(s *target, e *evidence) { e.Site.ScopeB.Host = e.Site.ScopeA.Host; s.Site = e.Site },
		"platform":             func(_ *target, e *evidence) { e.Site.Edge.Platform = contracts.ZSvirt },
		"manager":              func(_ *target, e *evidence) { e.Expanded.ManagerUID = object(9) },
		"pre-registration":     func(s *target, _ *evidence) { s.InitialA[0].RootUUID = id(7) },
		"peer drift":           func(_ *target, e *evidence) { e.Expanded.B[2].Address = "10.0.0.99" },
		"peer probe":           func(_ *target, e *evidence) { e.Final.ProbeB = false },
		"owner":                func(_ *target, e *evidence) { e.Final.B[0].ClusterUID = e.Site.A },
		"alias":                func(_ *target, e *evidence) { e.Expanded.A[3].VMUUID = e.Initial.B[0].VMUUID },
		"replacement":          func(_ *target, e *evidence) { e.Final.A[0].VMUUID = id(9) },
		"wrong scale":          func(_ *target, e *evidence) { e.Expanded.WorkersA = 2 },
		"peer write":           func(_ *target, e *evidence) { e.Writes[1].ClusterUID = e.Site.B },
		"audit coverage":       func(_ *target, e *evidence) { e.AuditStart = e.Up },
		"intent":               func(_ *target, e *evidence) { e.Writes[0].OperationID = e.Writes[1].OperationID },
		"phase":                func(_ *target, e *evidence) { e.Down = e.Up },
		"gap":                  func(_ *target, e *evidence) { e.Loads = slices.Delete(e.Loads, 3, 5) },
		"queue gap":            func(_ *target, e *evidence) { e.Loads[1].QueueNanos = nil },
		"metric":               func(_ *target, e *evidence) { e.Loads[5].OOM = nil },
		"wrong observer":       func(_ *target, e *evidence) { e.Loads[5].ManagerUID = object(7) },
		"impossible":           func(_ *target, e *evidence) { *e.Loads[1].MilliCPU = 2001 },
		"queue": func(_ *target, e *evidence) {
			e.Actions[2].StartedAt = e.Actions[2].EnqueuedAt.Add(-time.Second)
		},
		"unlogged peer action": func(_ *target, e *evidence) { e.Actions[3].CompletedAt = e.Up },
		"wrong machine":        func(_ *target, e *evidence) { e.Actions[3].VMUUID = e.Initial.A[0].VMUUID },
		"event scope":          func(_ *target, e *evidence) { e.Notices[0].ClusterUID = e.Site.B },
		"approval":             func(s *target, _ *evidence) { s.Rule = &limit{Mode: reportOnly} },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			s, e := synthetic(contracts.Cloud)
			change(&s, &e)
			if _, valid := evaluate(s, e, contracts.Cloud); valid {
				t.Fatal("accepted invalid evidence")
			}
		})
	}
}

func TestIncompleteDespiteEnoughPairs(t *testing.T) {
	s, e := synthetic(contracts.Cloud)
	s.Rule = &limit{reportOnly, strings.Repeat("b", 64)}
	a := e.Actions[3]
	for i, m := range e.Initial.A[:2] {
		a.ClusterUID = m.ClusterUID
		a.VMUUID = m.VMUUID
		a.ID = m.CreateID
		e.Actions = append(e.Actions, a)
		if i == 1 {
			e.Notices = append(e.Notices, notice{m.ClusterUID, a.ID, m.MachineUID, confirmed, a.CompletedAt, false})
		}
	}
	r, valid := evaluate(s, e, contracts.Cloud)
	l := r.Latency
	if !valid || l.Valid != 20 || l.P95 != passed || l.Outcome != insufficient || l.Missing != 1 || l.Incomparable != 1 {
		t.Fatal("incomplete pairs hidden by a valid percentile")
	}
	if l.QueueNanos.Value != int64(time.Second) || len(r.Stages) != 4 || r.Stages[3].MilliCPU.Value != 140 {
		t.Fatal("lost queue or peak evidence")
	}
}

func TestAbsentObservation(t *testing.T) {
	s, e := synthetic(contracts.Cloud)
	s.Rule = &limit{everyAction, strings.Repeat("b", 64)}
	e.Notices = nil
	r, valid := evaluate(s, e, contracts.Cloud)
	l := r.Latency
	if !valid || l.P95Seconds != nil || l.Missing != 20 || l.PerAction != insufficient || l.Outcome != insufficient {
		t.Fatal("missing visibility must not pass as zero delay")
	}
}

func TestDistinctSites(t *testing.T) {
	_, cloud := synthetic(contracts.Cloud)
	_, other := synthetic(contracts.ZSvirt)
	other.Site.Edge.BootID = object(41)
	other.Site.Edge.NamespaceUID = object(42)
	other.Site.Edge.CaptureDigest = "sha256:" + strings.Repeat("b", 64)
	other.Site.A, other.Site.B = object(43), object(44)
	other.Site.Edge.ConnectionID = "second"
	other.Site.ScopeA.ConnectionID = other.Site.Edge.ConnectionID
	other.Site.ScopeB.ConnectionID = other.Site.Edge.ConnectionID
	if distinct(cloud, other) {
		t.Fatal("reused member inventory")
	}
	other.Expanded.A = members(other.Site.A, 70)
	other.Expanded.B = members(other.Site.B, 80)[:3]
	other.Additional = nil
	if !distinct(cloud, other) {
		t.Fatal("independent sites rejected")
	}
	for name, change := range map[string]func(*scope){
		"manager":    func(s *scope) { s.Edge.NamespaceUID = cloud.Site.Edge.NamespaceUID },
		"boot":       func(s *scope) { s.Edge.BootID = cloud.Site.Edge.BootID },
		"capture":    func(s *scope) { s.Edge.CaptureDigest = cloud.Site.Edge.CaptureDigest },
		"connection": func(s *scope) { s.ScopeB.ConnectionID = cloud.Site.ScopeA.ConnectionID },
		"candidate":  func(s *scope) { s.CandidateDigest = cloud.Site.Edge.CaptureDigest },
	} {
		t.Run(name, func(t *testing.T) {
			copySite := other
			change(&copySite.Site)
			if distinct(cloud, copySite) {
				t.Fatal("mixed sites")
			}
		})
	}
}

// Historical ReportOnly samples can be analyzed, but cannot qualify a release.
// evaluate independently checks the digest format and the observed timings.
func sameHardLimit(approved, actual *limit) bool {
	return approved != nil && actual != nil && approved.Mode == everyAction &&
		approved.ApprovalSHA256 != "" && *approved == *actual
}

func TestReleaseRequiresHardLimit(t *testing.T) {
	policy := limit{everyAction, strings.Repeat("a", 64)}
	copyOfPolicy := policy
	if !sameHardLimit(&policy, &copyOfPolicy) {
		t.Fatal("matching hard limits rejected")
	}
	for _, other := range []*limit{
		nil,
		{reportOnly, policy.ApprovalSHA256},
		{everyAction, strings.Repeat("b", 64)},
		{everyAction, ""},
	} {
		if sameHardLimit(&policy, other) || sameHardLimit(other, &policy) ||
			(other != nil && other.Mode == reportOnly && sameHardLimit(other, other)) {
			t.Fatal("missing, inconsistent or reporting-only approval accepted")
		}
	}
}
