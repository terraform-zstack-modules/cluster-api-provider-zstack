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
	"encoding/json"
	"testing"
	"time"

	u "github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/unattended"
)

func fixture(t *testing.T, platform string) (Special, u.Plan) {
	t.Helper()
	p := u.Plan{Platform: platform, From: time.Now().UTC(), Until: time.Now().UTC().Add(time.Hour)}
	var s Special
	zero := 0
	for name, result := range expected(platform) {
		s.Cases = append(s.Cases, Case{Name: name, Origin: u.Digest([]byte(platform + name)), Recovery: u.Digest([]byte(platform + name + "recovery")), Observation: result, From: p.From, Until: p.Until,
			Pending: &zero, Unexplained: &zero, Expunged: &zero, Leaks: &zero, Interventions: &zero})
	}
	return s, p
}

func TestCases(t *testing.T) {
	for _, platform := range []string{"cloud", "zsvirt"} {
		s, p := fixture(t, platform)
		seen := map[string]bool{}
		if len(s.Cases) != 6 || !s.casesValid(p, seen) || s.casesValid(p, seen) {
			t.Fatal("case set or reuse")
		}
		for _, f := range []func(*Special){
			func(s *Special) { s.Cases = s.Cases[:5] },
			func(s *Special) { s.Cases[0].Name = s.Cases[1].Name },
			func(s *Special) { s.Cases[0].Observation = "Passed" },
			func(s *Special) { s.Cases[0].Interventions = nil },
			func(s *Special) { s.Cases[0].Until = s.Cases[0].From },
			func(s *Special) { s.Cases[0].Recovery = s.Cases[1].Origin },
		} {
			changed, _ := fixture(t, platform)
			f(&changed)
			if changed.casesValid(u.Plan{Platform: platform, From: p.From, Until: p.Until.Add(time.Minute)}, map[string]bool{}) {
				t.Fatal("accepted invalid case")
			}
		}
	}
}
func TestOutage(t *testing.T) {
	at := time.Now().UTC()
	r := u.Attempt{ID: testOriginal, Members: []u.Member{{VMUUID: testControl}}}
	data, err := json.Marshal(u.Capture{Events: []u.Event{
		{Action: "CreateVM", Target: testControl, At: at.Add(-time.Minute)},
		{Action: "StopVM", Target: testControl, At: at},
		{Action: "StartVM", Target: testControl, At: at.Add(time.Minute)},
		{Action: "BothCopiesAbsent", Target: testControl, At: at.Add(2 * time.Minute)},
	}})
	if err != nil {
		t.Fatal(err)
	}
	r.Sources = []string{u.Digest(data)}
	e := evidence{run: u.Run{Archive: func(string) ([]byte, error) { return data, nil }}}
	o := Outage{AttemptUID: r.ID, VMUUID: testControl, StopRequestedAt: at.Add(-5 * time.Second), Down: at.Add(-time.Second), Up: at.Add(75 * time.Second)}
	n := o.Up.Sub(o.Down).Nanoseconds()
	if !e.outage(r, o, n) || e.outage(r, o, n-1) {
		t.Fatal("duration mismatch")
	}
	invalid := o
	invalid.StopRequestedAt = at
	if e.outage(r, invalid, n) {
		t.Fatal("outage before dispatch")
	}
	invalid.StopRequestedAt = at.Add(-2 * time.Minute)
	if e.outage(r, invalid, n) {
		t.Fatal("dispatch before creation")
	}
	o.VMUUID = "worker"
	if e.outage(r, o, n) {
		t.Fatal("wrong member")
	}
}
