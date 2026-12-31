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

package unattended

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func hash(x string) string { return Digest([]byte(x)) }
func guid(n int) string    { return fmt.Sprintf("10000000-0000-4000-b000-%012x", n) }
func short(n int) string   { return fmt.Sprintf("%032x", n) }
func encode(t *testing.T, x any) []byte {
	t.Helper()
	b, err := json.Marshal(x)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type fixture struct {
	plan     Plan
	attempts []Attempt
	captures []map[string]*Capture
}

func generate(name string, n int) *fixture {
	site := 10000
	if name == virt {
		site = 20000
	}
	now := time.Date(2026, 12, 1, 2, 0, 0, 0, time.UTC)
	plan := Plan{Schema: Schema, Platform: name, ServerVersion: "5.5.22.430", SDK: "v0.0.10", Kubernetes: "v1.37.4", Endpoint: "ExternalTCP",
		Candidate: hash("candidate"), Manager: hash("manager"), Node: hash("node"), Template: hash("template"),
		SiteUID: guid(site), ConnectionID: name + "-site", Project: name + "-project", Owner: hash(name + "-owner"), Automation: hash(name + "-automation"), Reviewer: hash(name + "-reviewer"),
		PlatformClock: hash(name + "-pc"), ManagerClock: hash(name + "-mc"), ClockAuthority: hash(name + "-clock"), From: now, Until: now.Add(time.Hour * 24), Allowed: Allowed()}
	if name == virt {
		plan.ServerVersion = "1.2.0.62"
		plan.SDK = "v1.2.0"
	}
	f := &fixture{plan: plan}
	for i := 1; i <= n; i++ {
		base := site + 100*i
		from := now.Add(time.Duration(i) * time.Hour)
		key := guid(base)
		r := Attempt{ID: key, Kind: normal, Outcome: passed, Cold: from.Add(-time.Minute), From: from, Until: from.Add(45 * time.Minute),
			ManagerUID: guid(base + 1), BootUID: guid(base + 2), CloneUID: guid(base + 3), RebootUID: guid(base + 4),
			RequestUID: guid(base + 5), ClusterUID: guid(base + 6), InfrastructureUID: guid(base + 7),
			PublicPulls: new(int), PublicDependencies: new(int), ExtraTolerations: new(int), AdditionalCache: new(int)}
		r.Clock = Clock{Authority: plan.ClockAuthority, Platform: plan.PlatformClock, Manager: plan.ManagerClock, Comparison: "Comparable", From: r.Cold, Until: r.Until, Snapshot: hash(key + "clock")}
		r.Recovery = Closure{VerifiedAt: r.Until, Policy: "Delay", Audit: hash(key + "recovery"), RetainedBefore: hash(name + "stock"), RetainedAfter: hash(name + "stock"),
			Expunged: new(int), Pending: new(int), Unexplained: new(int)}
		for j := range 4 {
			root := base + 10*j + 10
			m := Member{Role: "Worker", MachineUID: guid(root), NodeUID: guid(root + 1), VMUUID: short(root + 2), RootUUID: short(root + 3), CreateID: short(root + 4)}
			if j == 0 {
				m.Role = "ControlPlane"
			}
			r.Members = append(r.Members, m)
			r.Recovery.Recycled = append(r.Recovery.Recycled, Recycled{m.VMUUID, m.RootUUID, "Destroyed", "Deleted"})
		}
		f.attempts = append(f.attempts, r)
		f.captures = append(f.captures, trace(plan, r, base))
	}
	return f
}

func trace(plan Plan, r Attempt, base int) map[string]*Capture {
	captures := map[string]*Capture{}
	for _, key := range []string{management, workload, gateway, login, network, inventory, platform} {
		captures[key] = &Capture{Plan: fingerprint(plan), Platform: plan.Platform, SiteUID: plan.SiteUID, AttemptUID: r.ID, Kind: normal, Source: key,
			From: r.Cold, Until: r.Until, OriginDigest: hash(r.ID + key), Before: new(uint64), After: new(uint64), Events: []Event{}}
	}
	pos := 0
	at := r.Cold
	emit := func(action, target, op string) {
		var rule Rule
		for _, x := range plan.Allowed {
			if x.Action == action {
				rule = x
				break
			}
		}
		principal := map[string]string{user: plan.Owner, controller: plan.Automation, observer: plan.Reviewer}[rule.Role]
		stream := captures[rule.Source]
		pos++
		*stream.After++
		stream.Events = append(stream.Events, Event{Cursor: *stream.After, Position: pos, At: at, Principal: principal, Action: action, Target: target, Operation: op, Verb: rule.Verb})
		at = at.Add(time.Second)
	}
	stages := func(names ...string) {
		for _, name := range names {
			emit(name, r.RequestUID, "")
		}
	}
	op := func(kind string, m Member, id string) {
		emit(kind, m.VMUUID, id)
		at = at.Add(59 * time.Second)
		emit(visible, m.VMUUID, id)
		emit(recheck, m.VMUUID, id)
		emit(recheck, m.VMUUID, id)
	}
	add := func(i int) {
		m := r.Members[i]
		op(create, m, m.CreateID)
		if i == 0 {
			stages("InstallCNI")
		}
		op(stop, m, short(base+50+i))
		op(start, m, short(base+60+i))
		emit(clean, m.VMUUID, "")
	}
	drop := func(i int) { m := r.Members[i]; op(retire, m, "retire-"+m.CreateID) }
	emit(coldStart, r.ManagerUID, "")
	emit(baselineRead, r.ManagerUID, "")
	at = r.From
	stages(submit, "Query", "Query", "Grant", "Register", "Endpoint")
	add(0)
	add(1)
	add(2)
	stages("Ready1+2", "Access", "ForeignDenied", "PodIP", "ClusterIP", "DNS", up)
	add(3)
	stages("Ready1+3", down)
	drop(2)
	drop(3)
	stages("SingleWorker", remove)
	drop(0)
	drop(1)
	stages("Revoke")
	at = r.Until
	stages(closeOut)
	return captures
}

func (f *fixture) run(t *testing.T) Run {
	t.Helper()
	l := Ledger{Plan: f.plan}
	store := map[string][]byte{}
	for i, r := range f.attempts {
		for _, key := range []string{management, workload, gateway, login, network, inventory, platform} {
			c := f.captures[i][key]
			if c == nil {
				continue
			}
			c.Summary = SummaryDigest(r)
			raw := encode(t, c)
			pin := Digest(raw)
			store[pin] = raw
			r.Sources = append(r.Sources, pin)
		}
		if _, err := l.Append(l.Checkpoint(), r); err != nil {
			t.Fatal(err)
		}
	}
	return Run{Ledger: encode(t, l), Checkpoint: l.Checkpoint(), Archive: func(d string) ([]byte, error) { return store[d], nil }}
}

func TestPair(t *testing.T) {
	c, v := generate(cloud, 3), generate(virt, 3)
	result, err := VerifyPair(c.run(t), v.run(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, report := range result {
		if report.Samples != 48 || report.Streak != 3 || report.Maximum != time.Minute || report.P95 != time.Minute {
			t.Fatal("wrong latency summary")
		}
	}
}

func TestIntervention(t *testing.T) {
	for _, manual := range []string{"Grant", "Endpoint", manualSSH, "Resubmit", "InstallCNI", "Recollect", "StopVM", "Cleanup"} {
		t.Run(manual, func(t *testing.T) {
			f := generate(cloud, 3)
			e := &f.captures[0][management].Events[1]
			e.Action, e.Principal, e.Verb = manual, hash("administrator"), write
			if _, err := Verify(f.run(t), cloud); err == nil {
				t.Fatal("manual action accepted")
			}
		})
	}
}

func TestRefuse(t *testing.T) {
	for name, change := range map[string]func(*fixture){
		"missing watermark": func(f *fixture) { f.captures[0][login].Before = nil },
		"grant before request": func(f *fixture) {
			e := &f.captures[0][inventory].Events[1]
			e.Action, e.Verb, e.Principal = "Grant", write, f.plan.Automation
		},
		"missing cold coverage": func(f *fixture) { f.captures[0][login].From = f.attempts[0].From },
		"site replacement":      func(f *fixture) { f.captures[0][workload].SiteUID = guid(7) },
		"missing login audit":   func(f *fixture) { delete(f.captures[0], login) },
		"ssh": func(f *fixture) {
			s := f.captures[0][login]
			*s.After++
			s.Events = []Event{{At: s.From, Cursor: 1, Position: 1, Action: manualSSH}}
		},
		"missing event":        func(f *fixture) { f.captures[0][platform].Events = slices.Delete(f.captures[0][platform].Events, 0, 1) },
		"gap":                  func(f *fixture) { f.captures[0][platform].Events[0].Cursor++ },
		"late audit":           func(f *fixture) { f.captures[0][gateway].From = f.attempts[0].From.Add(time.Second) },
		"duplicate write":      func(f *fixture) { e := &f.captures[0][management].Events[1]; e.Action, e.Verb = submit, write },
		"write as observation": func(f *fixture) { f.captures[0][platform].Events[1].Verb = write },
		"manual CNI":           func(f *fixture) { f.captures[0][workload].Events[0].Principal = f.plan.Owner },
		"one outlier": func(f *fixture) {
			for i, e := range f.captures[0][management].Events {
				if e.Action == visible {
					f.captures[0][management].Events[i].At = e.At.Add(time.Nanosecond)
					break
				}
			}
		},
		"missing visibility": func(f *fixture) {
			s := f.captures[0][management]
			for i, e := range s.Events {
				if e.Action == visible {
					s.Events[i].Operation = short(9999)
					break
				}
			}
		},
		"invalid clock":         func(f *fixture) { f.attempts[0].Clock.Comparison = "Unknown" },
		"missing clock":         func(f *fixture) { f.attempts[0].Clock.Snapshot = "" },
		"wrong source":          func(f *fixture) { f.captures[0][login].Platform = virt },
		"reused source":         func(f *fixture) { f.captures[0][login].OriginDigest = f.captures[1][network].OriginDigest },
		"reused identity":       func(f *fixture) { f.attempts[0].ManagerUID = f.attempts[1].BootUID },
		"rehearsal":             func(f *fixture) { f.attempts[0].Kind = "Rehearsal" },
		"fault injection":       func(f *fixture) { f.attempts[0].Kind = "Specialty" },
		"missing explicit zero": func(f *fixture) { f.attempts[0].PublicPulls = nil },
		"stock changed":         func(f *fixture) { f.attempts[0].Recovery.RetainedAfter = hash("lost") },
		"pending deletion":      func(f *fixture) { *f.attempts[0].Recovery.Pending = 1 },
		"wrong disk":            func(f *fixture) { f.attempts[0].Recovery.Recycled[0].RootUUID = short(88) },
		"time overlap":          func(f *fixture) { f.attempts[1].Cold = f.attempts[0].Until },
	} {
		t.Run(name, func(t *testing.T) {
			f := generate(cloud, 3)
			change(f)
			if _, err := Verify(f.run(t), cloud); err == nil {
				t.Fatal("invalid evidence accepted")
			}
		})
	}
}

func TestChain(t *testing.T) {
	f := generate(cloud, 5)
	failed := &f.attempts[1]
	failed.Outcome, failed.Failure = "Failed", "Intervention"
	f.captures[1][management].Events[1].Action = "ManualResubmit"
	run := f.run(t)
	report, err := Verify(run, cloud)
	if err != nil || report.Streak != 3 || len(report.Rounds) != 5 || report.Rounds[1].Failure != "Intervention" ||
		report.Rounds[1].Recovery != failed.Recovery.Audit || report.Rounds[1].Recycled != 4 {
		t.Fatal("failure history lost", err)
	}
	var original Ledger
	if !decode(run.Ledger, &original) || original.Entries[2].RetryFor != failed.ID {
		t.Fatal("retry not linked")
	}
	shortRun := run
	shortLedger := original
	shortLedger.Entries = shortLedger.Entries[:4]
	shortRun.Ledger = encode(t, shortLedger)
	shortRun.Checkpoint = shortLedger.Checkpoint()
	if _, err := Verify(shortRun, cloud); err != ErrIncomplete {
		t.Fatal("nonconsecutive passes counted")
	}
	for name, change := range map[string]func(*Ledger){
		"delete failure":        func(l *Ledger) { l.Entries = slices.Delete(l.Entries, 1, 2) },
		"change failed closure": func(l *Ledger) { l.Entries[1].Attempt.Recovery.Audit = hash("replacement") },
		"retry":                 func(l *Ledger) { l.Entries[2].RetryFor = "" },
		"truncate":              func(l *Ledger) { l.Entries = l.Entries[:4] },
		"replace plan":          func(l *Ledger) { l.Plan.ServerVersion = "7.5.1" },
		"allow administrator": func(l *Ledger) {
			l.Plan.Allowed = append(l.Plan.Allowed, Rule{login, "Administrator", manualSSH, write})
		},
	} {
		t.Run(name, func(t *testing.T) {
			var l Ledger
			if !decode(run.Ledger, &l) {
				t.Fatal("baseline")
			}
			change(&l)
			altered := run
			altered.Ledger = encode(t, l)
			if _, err := Verify(altered, cloud); err == nil {
				t.Fatal("chain tampering accepted")
			}
		})
	}
	for _, pin := range original.Entries[0].Attempt.Sources {
		replaced := run
		replaced.Archive = func(digest string) ([]byte, error) {
			if digest == pin {
				return []byte("{}"), nil
			}
			return run.Archive(digest)
		}
		if _, err := Verify(replaced, cloud); err == nil {
			t.Fatal("unverified archive")
		}
	}
	*failed.Recovery.Unexplained = 1
	if _, err := Verify(f.run(t), cloud); err == nil {
		t.Fatal("failed attempt abandoned")
	}
}

func TestIndependence(t *testing.T) {
	left := generate(cloud, 3)
	a := left.run(t)
	for name, change := range map[string]func(*fixture){
		"same site": func(f *fixture) { f.plan.SiteUID = left.plan.SiteUID },
		"cross-type compact": func(f *fixture) {
			id := strings.ReplaceAll(left.attempts[1].RequestUID, "-", "")
			f.attempts[1].Members[0].RootUUID = id
			f.attempts[1].Recovery.Recycled[0].RootUUID = id
		},
		"request": func(f *fixture) { f.attempts[1].ClusterUID = left.attempts[2].ClusterUID },
		"node":    func(f *fixture) { f.attempts[2].Members[0].NodeUID = left.attempts[1].Members[2].NodeUID },
		"manager": func(f *fixture) {
			f.attempts[1].ManagerUID = left.attempts[0].CloneUID
			for i := range 2 {
				f.captures[1][inventory].Events[i].Target = f.attempts[1].ManagerUID
			}
		},
		"origin":    func(f *fixture) { f.captures[2][gateway].OriginDigest = left.captures[1][login].OriginDigest },
		"inventory": func(f *fixture) { f.attempts[1].Recovery.Audit = left.attempts[0].Recovery.Audit },
		"clock":     func(f *fixture) { f.attempts[0].Clock.Snapshot = left.attempts[2].Clock.Snapshot },
		"candidate": func(f *fixture) { f.plan.Candidate = hash("different") },
	} {
		t.Run(name, func(t *testing.T) {
			f := generate(virt, 3)
			change(f)
			for _, streams := range f.captures {
				for _, s := range streams {
					s.Plan = fingerprint(f.plan)
					s.SiteUID = f.plan.SiteUID
				}
			}
			b := f.run(t)
			if _, err := Verify(b, virt); err != nil {
				t.Fatal("negative test invalid on its own", err)
			}
			if _, err := VerifyPair(a, b); err != ErrShared {
				t.Fatal("cross-platform reuse accepted", err)
			}
		})
	}
	if _, err := VerifyPair(a, a); err == nil {
		t.Fatal("single platform accepted")
	}
}

func TestCheckpoints(t *testing.T) {
	f := generate(cloud, 1)
	l := Ledger{Plan: f.plan}
	seal := l.Checkpoint()
	current, err := l.Append(seal, f.attempts[0])
	if err != nil {
		t.Fatal(err)
	}
	f.attempts[0].Members[0].VMUUID = ""
	*f.attempts[0].PublicPulls = 1
	if current != l.Checkpoint() {
		t.Fatal("mutable input aliased")
	}
	if _, err = l.Append(seal, f.attempts[0]); err == nil {
		t.Fatal("stale predecessor")
	}
}

const manualSSH = "SSH"
