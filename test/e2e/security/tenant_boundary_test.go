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

package security

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	strict "sigs.k8s.io/json"
)

const (
	virtPlatform   = "zsvirt"
	readAction     = "read"
	writeAction    = "write"
	downloadAction = "download"
	eventSource    = "events"
	workloadOnly   = "WorkloadOnly"
	present        = "Present"
	absent         = "Absent"
	cloudPlatform  = "cloud"
)

type domain struct {
	Namespace, Principal, Cluster, Project, Marker string
}

type subject struct{ Cluster, Machine, VM, Marker string }

type pin struct {
	Access, Method                  string
	Subjects                        []subject
	Candidate, Platform, Management string
	Domains                         []domain
}

type decision struct {
	Principal, Cluster, Action, Audit, Before, After, Output string
	HTTP                                                     int
	ObservedAt                                               time.Time
}

type scan struct {
	Source, Capture           string
	Records, PositiveControls int
	Matches                   *int
}

type campaign struct {
	Target    pin
	Decisions []decision
	Scans     []scan
	Machines  []retention
}

type seen map[string]bool

func (ids seen) add(values ...string) bool {
	for _, v := range values {
		raw, err := hex.DecodeString(v)
		if err != nil || len(raw) != sha256.Size || hex.EncodeToString(raw) != v || v == fmt.Sprintf("%064d", 0) || ids[v] {
			return false
		}
		ids[v] = true
	}
	return true
}

func (c campaign) valid(p pin) bool {
	return c.verify(p, seen{})
}

func (c campaign) verify(p pin, ids seen) bool {
	if p.Access != "Gateway" || p.Method != "StopStart" || p.Access != c.Target.Access || p.Method != c.Target.Method {
		return false
	}
	if !slices.Equal(p.Subjects, c.Target.Subjects) || len(p.Subjects) != len(c.Machines) {
		return false
	}
	for i, m := range c.Machines {
		if p.Subjects[i] != (subject{m.Cluster, m.Machine, m.VM, m.Marker}) {
			return false
		}
	}
	if len(p.Domains) != 2 || !slices.Equal(p.Domains, c.Target.Domains) || c.Target.Management != p.Management ||
		c.Target.Platform != p.Platform || c.Target.Candidate != p.Candidate ||
		(p.Platform != cloudPlatform && p.Platform != virtPlatform) ||
		!(seen{}).add(p.Candidate) || !ids.add(p.Management) {
		return false
	}
	for _, d := range p.Domains {
		if !ids.add(d.Namespace, d.Principal, d.Project, d.Cluster, d.Marker) {
			return false
		}
	}
	return c.boundaries(ids) && c.retained(ids) && c.scanned(ids)
}

func (c campaign) boundaries(ids seen) bool {
	type key struct{ actor, cluster, action string }
	expected := map[key]bool{}
	for _, d := range c.Target.Domains {
		for _, other := range c.Target.Domains {
			for _, action := range []string{readAction, writeAction, downloadAction} {
				expected[key{d.Principal, other.Cluster, action}] = d == other
			}
		}
	}
	for _, v := range c.Decisions {
		k := key{v.Principal, v.Cluster, v.Action}
		allow, ok := expected[k]
		if !ok || !ids.add(v.Audit) || v.ObservedAt.IsZero() || !(seen{}).add(v.Before) || !(seen{}).add(v.After) {
			return false
		}
		delete(expected, k)
		if !allow {
			if v.HTTP != 403 || v.Before != v.After || v.Output != "DeniedNoData" {
				return false
			}
			continue
		}
		if v.HTTP < 200 || v.HTTP >= 300 || (v.Before != v.After) != (v.Action == writeAction) ||
			v.Output != map[string]string{readAction: "Owned", writeAction: "Applied", downloadAction: workloadOnly}[v.Action] {
			return false
		}
	}
	return len(expected) == 0
}

func (c campaign) scanned(ids seen) bool {
	expected := map[string]bool{"image": true, "status": true, eventSource: true,
		"logs": true, "tasks": true, "audit": true}
	for _, s := range c.Scans {
		if !expected[s.Source] || !ids.add(s.Capture) || s.Records < 1 ||
			s.PositiveControls != len(c.Machines)+len(c.Target.Domains) ||
			s.Matches == nil || *s.Matches != 0 {
			return false
		}
		delete(expected, s.Source)
	}
	return len(expected) == 0
}

func readPrivate(t *testing.T, path string, out any) {
	t.Helper()
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > 1<<20 {
		t.Fatal("private evidence required")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("evidence unavailable")
	}
	if issues, err := strict.UnmarshalStrict(raw, out); err != nil || len(issues) != 0 {
		t.Fatal("invalid evidence schema")
	}
}

func TestSecurityEvidence(t *testing.T) {
	target, hasTarget := os.LookupEnv("CAPZ_SECURITY_TARGET")
	record, hasRecord := os.LookupEnv("CAPZ_SECURITY_EVIDENCE")
	if !hasTarget && !hasRecord {
		t.Skip("requires independent live captures for both platforms")
	}
	var pins []pin
	var reports []campaign
	readPrivate(t, target, &pins)
	readPrivate(t, record, &reports)
	if len(pins) != 2 || len(reports) != 2 || pins[0].Platform == pins[1].Platform ||
		pins[0].Candidate != pins[1].Candidate {
		t.Fatal("two platforms on one candidate required")
	}
	ids := seen{}
	for i, p := range pins {
		if !reports[i].verify(p, ids) {
			t.Fatal("tenant or bootstrap evidence rejected")
		}
	}
}

func token(i int) string { return fmt.Sprintf("%064x", i) }
func fixture() campaign  { return sample(0) }
func sample(offset int) campaign {
	key := func(i int) string { return token(i + offset) }
	p := pin{Candidate: token(1), Access: "Gateway", Method: "StopStart",
		Platform: cloudPlatform, Management: key(2), Domains: []domain{
			{key(3), key(4), key(5), key(6), key(7)}, {key(8), key(9), key(10), key(11), key(12)}}}
	c := campaign{Target: p}
	for i, d := range p.Domains {
		for _, target := range p.Domains {
			for _, action := range []string{readAction, writeAction, downloadAction} {
				v := decision{d.Principal, target.Cluster, action, key(100 + len(c.Decisions)), key(90),
					key(90), "DeniedNoData", 403, time.Unix(10, 0)}
				if d == target {
					v.HTTP = 200
					v.Output = map[string]string{readAction: "Owned", writeAction: "Applied", downloadAction: workloadOnly}[action]
					if action == writeAction {
						v.After = key(91)
					}
				}
				c.Decisions = append(c.Decisions, v)
			}
		}
		m := machine(d.Cluster, offset+200+20*i)
		c.Machines = append(c.Machines, m)
		c.Target.Subjects = append(c.Target.Subjects, subject{m.Cluster, m.Machine, m.VM, m.Marker})
	}
	for i, k := range []string{"image", "status", eventSource, "logs", "tasks", "audit"} {
		c.Scans = append(c.Scans, scan{k, key(50 + i), 1, 4, new(int)})
	}
	return c
}

func TestReusedEvidence(t *testing.T) {
	a, b := sample(0), sample(1000)
	b.Target.Platform = virtPlatform
	ids := seen{}
	if !a.verify(a.Target, ids) || !b.verify(b.Target, ids) {
		t.Fatal("independent records rejected")
	}
	for _, change := range []func(*campaign){
		func(c *campaign) { *c = fixture(); c.Target.Platform = virtPlatform },
		func(c *campaign) { c.Decisions[0].Audit = a.Decisions[0].Audit },
		func(c *campaign) { c.Machines[0].Restart.Boot = a.Machines[0].Restart.Boot },
		func(c *campaign) { c.Scans[0].Capture = a.Scans[0].Capture },
	} {
		ids = seen{}
		c := sample(1000)
		c.Target.Platform = virtPlatform
		change(&c)
		if !a.verify(a.Target, ids) || c.verify(c.Target, ids) {
			t.Fatal("reused evidence accepted")
		}
	}
}

func TestTenantBoundary(t *testing.T) {
	p := fixture().Target
	for _, change := range []func(*campaign){
		func(c *campaign) { c.Machines = c.Machines[1:] },
		func(c *campaign) { c.Decisions[3].HTTP = 200 },
		func(c *campaign) { c.Decisions[4].After = token(80) },
		func(c *campaign) { c.Decisions[5].Output = workloadOnly },
		func(c *campaign) { c.Decisions[1].After = c.Decisions[1].Before },
		func(c *campaign) { c.Decisions[1].Audit = c.Decisions[0].Audit },
		func(c *campaign) { c.Decisions = c.Decisions[1:] },
		func(c *campaign) { c.Target.Domains[0].Cluster = token(55) },
		func(c *campaign) { c.Scans[0].Matches = nil },
		func(c *campaign) { *c.Scans[1].Matches = 1 },
		func(c *campaign) { c.Scans[2].PositiveControls-- },
		func(c *campaign) { c.Scans[3].Source = eventSource },
		func(c *campaign) { c.Scans = c.Scans[1:] },
	} {
		c := fixture()
		change(&c)
		if c.valid(p) {
			t.Fatal("invalid tenant evidence accepted")
		}
	}
}
