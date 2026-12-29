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

package campaign

import (
	"slices"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
)

const member = "membership"

type listener struct{ Target, Owner, Client, Old, New string }
type sample struct {
	Start, End time.Time
	Result     *int
}
type timeline struct {
	Samples []sample
	Gaps    [][2]time.Time
}
type event struct {
	At                                               time.Time
	Phase, Platform, Target, Owner, Client, Revision string
	Result                                           *int
	Members                                          []string
	Retained                                         bool
	Timeline                                         *timeline
}

// Recompute gaps using the bounds of the last good sample and recovery,
// exactly as the delegated listener does. A gap is not zero downtime.
func (l *timeline) valid(before, dual, replaced, after time.Time) bool {
	if l == nil || len(l.Samples) < 2 {
		return false
	}
	var gaps [][2]time.Time
	lastGood := time.Time{}
	prev := before
	var down bool
	for _, s := range l.Samples {
		if s.Result == nil || *s.Result < 0 || !times(prev, s.Start, s.End, after) {
			return false
		}
		prev = s.End
		if *s.Result != 0 {
			down = true
			continue
		}
		if down {
			gaps = append(gaps, [2]time.Time{lastGood, s.End})
		}
		lastGood = s.Start
		down = false
	}
	first, last := l.Samples[0], l.Samples[len(l.Samples)-1]
	return *first.Result == 0 && *last.Result == 0 && first.End.Before(dual) && last.Start.After(replaced) &&
		slices.Equal(gaps, l.Gaps)
}
func (e event) matches(p enrollment, members []string) bool {
	l := p.Listener
	return e.Platform == p.Target.Platform && e.Target == l.Target && e.Owner == l.Owner && e.Client == l.Client &&
		e.Result != nil && *e.Result == 0 && e.Retained && e.Members != nil && slices.Equal(e.Members, members) &&
		(e.Phase == "switch") == (e.Timeline != nil)
}
func (p enrollment) cutover(f files) bool {
	l := p.Listener
	var raw struct {
		Target seal
		Events []event
	}
	if !strictJSON(f["cutover.json"], &raw) || raw.Target != p.Target || !uniqueHashes(l.Target, l.Owner, l.Client, l.Old, l.New) {
		return false
	}

	phases := []string{"listening", member, "attach", member, member, "switch", member, "detach"}
	sets := [][]string{{}, {l.Old}, {l.Old}, {l.Old, l.New}, {l.New}, {l.New}, {}, {}}
	var events []event
	seen := map[string]bool{}
	var prior event
	for _, e := range raw.Events {
		if !times(e.At) || !e.At.After(prior.At) {
			return false
		}
		if e.Phase == "inspect" {
			if prior.Phase == "" || !e.matches(p, prior.Members) || e.Revision != prior.Revision {
				return false
			}
			prior = e
			continue
		}
		n := len(events)
		if n >= len(phases) || e.Phase != phases[n] || !e.matches(p, sets[n]) || e.Revision == "" {
			return false
		}
		if n == 0 || e.Phase == member {
			if seen[e.Revision] {
				return false
			}
			seen[e.Revision] = true
		} else if e.Revision != prior.Revision {
			return false
		}
		events = append(events, e)
		prior = e
	}
	return len(events) == len(phases) && events[5].Timeline.valid(events[2].At, events[3].At, events[4].At, events[5].At)
}

func uniqueHashes(values ...string) bool {
	seen := map[string]bool{}
	for _, v := range values {
		if !hash(v) || seen[v] {
			return false
		}
		seen[v] = true
	}
	return true
}

type diagnosis struct {
	UID          string
	Generation   int64
	Ready        metav1.Condition
	Blocker      cluster.Blocker
	SourceDigest string
}

func diagnostics(b []byte, s seal, h *history) bool {
	var d struct {
		Target seal
		Cases  []diagnosis
		Image  imageProbe
	}
	need := map[string]bool{"Network": true, "Bootstrap": true, "Authorization": true, "Identity": true}
	if !strictJSON(b, &d) || d.Target != s || len(d.Cases) != len(need) {
		return false
	}
	objects := map[string]bool{}
	for _, x := range d.Cases {
		if !valid(x.UID, guid) || !hash(x.SourceDigest) || !h.fresh(x.SourceDigest) || !need[x.Blocker.Stage] ||
			x.Ready.Type != readyState || x.Ready.Status != metav1.ConditionFalse || x.Generation <= 0 ||
			x.Ready.ObservedGeneration != x.Generation || x.Blocker.Object == "Infrastructure" || x.Ready.Message != "" {
			return false
		}
		result := cluster.DiagnoseConditions(x.Blocker.Object, x.Generation, []metav1.Condition{x.Ready})
		if len(result.Blockers) != 1 || result.Blockers[0] != x.Blocker {
			return false
		}
		delete(need, x.Blocker.Stage)
		// One object can exhibit multiple failures within a platform.
		if !objects[x.UID] && !h.fresh(x.UID) {
			return false
		}
		objects[x.UID] = true
	}
	return len(need) == 0 && d.Image.validFor(s.Platform, h)
}
