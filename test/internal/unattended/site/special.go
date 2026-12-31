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
	"strings"
	"time"

	u "github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/unattended"
	strict "sigs.k8s.io/json"
)

// Special is an independently approved, redacted annex. Its digest is
// separate from the normal attempts; cases never count towards the streak.
type Special struct {
	Bindings                                           []Binding
	Platform, SiteUID, Candidate, Reviewer, Plan, Head string
	InterruptionNanos                                  []int64
	Interruptions                                      []Outage
	Cases                                              []Case
}

type Outage struct {
	AttemptUID, VMUUID, Origin string
	StopRequestedAt, Down, Up  time.Time
}

type Case struct {
	Name, Origin, Recovery, Observation                  string
	From, Until                                          time.Time
	Pending, Unexplained, Expunged, Leaks, Interventions *int
}

func expected(platform string) map[string]string {
	cases := map[string]string{"Cancellation": "Reclaimed", "PDB": "DrainBlocked", "TwoTenants": "ForeignDenied"}
	if platform == cloudPlatform {
		cases["LateResult"] = "ReconciledOnce"
		cases["ExpiredEvidence"] = "Rejected"
		cases["ControllerRestart"] = "ResumedOnce"
	} else {
		cases["GatewayDenied"] = "Rejected"
		cases["Disconnect"] = "OutcomeUnknown"
		cases["DelayedCleanup"] = "DeliveryBlocked"
	}
	return cases
}

func unique(seen map[string]bool, id string) bool {
	if !digest.MatchString(id) || seen[id] || id == "sha256:"+strings.Repeat("0", 64) {
		return false
	}
	seen[id] = true
	return true
}

func (s Special) casesValid(p u.Plan, seen map[string]bool) bool {
	want := expected(p.Platform)
	for _, c := range s.Cases {
		if c.Observation == "" || want[c.Name] != c.Observation || !unique(seen, c.Origin) || !unique(seen, c.Recovery) ||
			c.From.Location() != time.UTC || c.Until.Location() != time.UTC || c.From.Before(p.From) || !c.Until.After(c.From) || c.Until.After(p.Until) {
			return false
		}
		for _, v := range []*int{c.Pending, c.Unexplained, c.Expunged, c.Leaks, c.Interventions} {
			if v == nil || *v != 0 {
				return false
			}
		}
		delete(want, c.Name)
	}
	return len(want) == 0
}

// Require a data-plane outage within the control VM's stop/start journey,
// not an estimate derived from the duration of a platform task.
func (e *evidence) outage(r u.Attempt, o Outage, nanos int64) bool {
	if len(r.Members) == 0 || r.Members[0].VMUUID != o.VMUUID || r.ID != o.AttemptUID || o.Down.Location() != time.UTC || o.Up.Location() != time.UTC || nanos <= 0 || o.Up.Sub(o.Down).Nanoseconds() != nanos {
		return false
	}
	var created, stopped, started, cleaned time.Time
	for _, pin := range r.Sources {
		b, err := e.run.Archive(pin)
		if err != nil {
			return false
		}
		var c u.Capture
		if bad, err := strict.UnmarshalStrict(b, &c); err != nil || len(bad) != 0 {
			return false
		}
		for _, event := range c.Events {
			if event.Target != o.VMUUID {
				continue
			}
			switch event.Action {
			case "CreateVM":
				created = event.At
			case "StopVM":
				stopped = event.At
			case "StartVM":
				started = event.At
			case "BothCopiesAbsent":
				cleaned = event.At
			}
		}
	}
	// Guest shutdown can interrupt the API before the platform confirms Stopped.
	return !created.IsZero() && o.StopRequestedAt.Location() == time.UTC &&
		o.StopRequestedAt.After(created) && !o.StopRequestedAt.After(stopped) &&
		!o.Down.Before(o.StopRequestedAt) && o.Down.Before(started) &&
		stopped.Before(started) && !o.Up.Before(started) && !o.Up.After(cleaned)
}

func (e *evidence) check(seen map[string]bool) bool {
	s, p := e.special, e.ledger.Plan
	if s.Platform != p.Platform || s.SiteUID != p.SiteUID || s.Candidate != p.Candidate || s.Reviewer != p.Reviewer || s.Plan != e.run.Checkpoint.Plan || s.Head != e.run.Checkpoint.Head || len(s.Interruptions) != len(s.InterruptionNanos) || !s.casesValid(p, seen) {
		return false
	}
	if len(s.Bindings) != len(e.ledger.Entries) {
		return false
	}
	n := 0
	for i, row := range e.ledger.Entries {
		r := row.Attempt
		if !s.Bindings[i].validFor(p, r, seen) {
			return false
		}
		if r.Outcome != passed {
			continue
		}
		if n >= len(s.Interruptions) || !unique(seen, s.Interruptions[n].Origin) || !e.outage(r, s.Interruptions[n], s.InterruptionNanos[n]) {
			return false
		}
		n++
	}
	return n == len(s.Interruptions)
}

// Keep the independent annex separate from the sources already used for
// a normal round, even when a different platform claims the same digest.
func (e *evidence) reserve(seen map[string]bool) bool {
	local := map[string]bool{}
	remember := func(id string) bool {
		if id == "" || local[id] {
			return true
		}
		if seen[id] || !unique(local, id) {
			return false
		}
		seen[id] = true
		e.origins = append(e.origins, id)
		return true
	}
	for _, row := range e.ledger.Entries {
		r := row.Attempt
		for _, id := range []string{r.Recovery.Audit, r.Clock.Snapshot, r.Recovery.RetainedBefore, r.Recovery.RetainedAfter} {
			if !remember(id) {
				return false
			}
		}
		for _, pin := range r.Sources {
			b, err := e.run.Archive(pin)
			if err != nil {
				return false
			}
			var c u.Capture
			if bad, err := strict.UnmarshalStrict(b, &c); err != nil || len(bad) > 0 {
				return false
			}
			if !remember(c.OriginDigest) {
				return false
			}
			seen[pin] = true
		}
	}
	return true
}
