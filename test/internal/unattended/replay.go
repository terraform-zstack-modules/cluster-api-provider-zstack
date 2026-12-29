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
	"regexp"
	"slices"
	"strings"
	"time"
)

type Run struct {
	Ledger     []byte
	Checkpoint Checkpoint
	Archive    Archive
}
type Round struct {
	ID, Outcome, Failure, Recovery string
	Recycled                       int
	Duration, ColdToRequest        time.Duration
}
type Report struct {
	Platform, Head  string
	Rounds          []Round
	Streak, Samples int
	P95, Maximum    time.Duration
}
type history struct {
	plan       Plan
	checkpoint Checkpoint
	archive    Archive
	seen       map[string]bool
	report     Report
	delays     []time.Duration
}

func (h *history) fresh(pattern *regexp.Regexp, values ...string) bool {
	for _, v := range values {
		if !valid(pattern, v) {
			return false
		}
		key := strings.ReplaceAll(v, "-", "")
		if h.seen[key] {
			return false
		}
		h.seen[key] = true
	}
	return true
}
func zeros(xs ...*int) bool {
	for _, x := range xs {
		if x == nil || *x != 0 {
			return false
		}
	}
	return true
}

func (h *history) reconciled(r Attempt) bool {
	close := r.Recovery
	if close.Recycled == nil || r.Members == nil || close.Policy != "Delay" || !utc(close.VerifiedAt) || close.VerifiedAt.Before(r.From) || close.VerifiedAt.After(r.Until) ||
		!h.fresh(sha, close.Audit) || !valid(sha, close.RetainedBefore) || close.RetainedAfter != close.RetainedBefore ||
		!zeros(close.Pending, close.Unexplained, close.Expunged) || len(r.Members) != len(close.Recycled) {
		return false
	}
	h.seen[close.RetainedBefore] = true
	remaining := map[string]string{}
	for _, m := range r.Members {
		if !h.fresh(uuid, m.VMUUID, m.RootUUID, m.CreateID) || !h.fresh(uid, m.MachineUID) ||
			(r.Outcome == passed || m.NodeUID != "") && !h.fresh(uid, m.NodeUID) {
			return false
		}
		remaining[m.VMUUID] = m.RootUUID
	}
	for _, rec := range close.Recycled {
		if rec.VMState != "Destroyed" || rec.RootState != "Deleted" || rec.RootUUID == "" || remaining[rec.VMUUID] != rec.RootUUID {
			return false
		}
		delete(remaining, rec.VMUUID)
	}
	return len(remaining) == 0
}

func (h *history) attempt(r Attempt, last time.Time) bool {
	if r.Kind != normal || !h.fresh(uid, r.ID) || !utc(r.Cold) || !utc(r.From) || !utc(r.Until) ||
		!r.Cold.After(last) || r.Cold.Before(h.plan.From) || !r.From.After(r.Cold) || !r.Until.After(r.From) || r.Until.After(h.plan.Until) ||
		!h.reconciled(r) {
		return false
	}
	for _, v := range []string{r.ManagerUID, r.BootUID, r.RebootUID, r.CloneUID, r.RequestUID, r.ClusterUID, r.InfrastructureUID} {
		if (r.Outcome == passed || v != "") && !h.fresh(uid, v) {
			return false
		}
	}
	events, ok := h.events(r)
	if !ok {
		return false
	}
	if r.Outcome != passed {
		if (r.Outcome != "Failed" && r.Outcome != "Blocked") || !slices.Contains([]string{"Boot", "Authorization", "Intervention", "Delivery", "Scale", "Cleanup", "MissingAudit", "Latency", "Infrastructure"}, r.Failure) {
			return false
		}
		h.report.Streak = 0
		h.delays = nil
	} else {
		if !h.validClock(r) {
			return false
		}
		delays, ok := journey(r, events)
		if !ok {
			return false
		}
		h.delays = append(h.delays, delays...)
		h.report.Streak++
	}
	h.report.Rounds = append(h.report.Rounds, Round{ID: r.ID, Outcome: r.Outcome, Failure: r.Failure, Recovery: r.Recovery.Audit,
		Recycled: len(r.Recovery.Recycled), Duration: r.Until.Sub(r.From), ColdToRequest: r.From.Sub(r.Cold)})
	return true
}

func replay(run Run, platformName string) (*history, error) {
	var l Ledger
	if run.Archive == nil || !decode(run.Ledger, &l) || !l.Plan.valid() || l.Plan.Platform != platformName || l.Checkpoint() != run.Checkpoint ||
		len(l.Entries) < 1 || len(l.Entries) > 128 {
		return nil, ErrLedger
	}
	h := &history{plan: l.Plan, archive: run.Archive, checkpoint: run.Checkpoint, seen: map[string]bool{},
		report: Report{Platform: platformName, Head: run.Checkpoint.Head}}
	if !h.fresh(uid, l.Plan.SiteUID) || !h.fresh(sha, l.Plan.PlatformClock, l.Plan.ManagerClock, l.Plan.ClockAuthority) {
		return nil, ErrLedger
	}
	prev, retry, last := run.Checkpoint.Plan, "", time.Time{}
	for i, row := range l.Entries {
		if row.Number != i+1 || row.Previous != prev || row.RetryFor != retry {
			return nil, ErrLedger
		}
		r := row.Attempt
		if !h.attempt(r, last) {
			return nil, ErrEvidence
		}
		prev, retry, last = fingerprint(row), "", r.Until
		if r.Outcome != passed {
			retry = r.ID
		}
	}
	h.report.Samples = len(h.delays)
	if h.report.Streak < 3 || len(h.delays) < 20 {
		return nil, ErrIncomplete
	}
	slices.Sort(h.delays)
	h.report.P95 = h.delays[(95*len(h.delays)+99)/100-1]
	h.report.Maximum = h.delays[len(h.delays)-1]
	if h.report.P95 > time.Minute || h.report.Maximum > time.Minute {
		return nil, ErrEvidence
	}
	return h, nil
}

func Verify(run Run, platformName string) (Report, error) {
	h, err := replay(run, platformName)
	if err != nil {
		return Report{}, err
	}
	return h.report, nil
}

// VerifyPair requires the same candidate and distinct site and evidence
// identities. A missing side cannot be inferred from the other report.
func VerifyPair(left, right Run) ([2]Report, error) {
	var empty [2]Report
	a, err := replay(left, cloud)
	if err != nil {
		return empty, err
	}
	b, err := replay(right, virt)
	if err != nil {
		return empty, err
	}
	x, y := a.plan, b.plan
	if x.Candidate != y.Candidate || x.Kubernetes != y.Kubernetes || x.Template != y.Template || x.Manager != y.Manager || x.Node != y.Node ||
		x.ConnectionID == y.ConnectionID {
		return empty, ErrShared
	}
	for k := range a.seen {
		if b.seen[k] {
			return empty, ErrShared
		}
	}
	return [2]Report{a.report, b.report}, nil
}

func (h *history) validClock(r Attempt) bool {
	clock := r.Clock
	return r.Failure == "" && zeros(r.PublicPulls, r.PublicDependencies, r.AdditionalCache, r.ExtraTolerations) &&
		clock.Authority == h.plan.ClockAuthority && clock.Platform == h.plan.PlatformClock && clock.Manager == h.plan.ManagerClock &&
		clock.Comparison == "Comparable" && h.fresh(sha, clock.Snapshot) && utc(clock.From) && utc(clock.Until) &&
		!clock.From.After(r.Cold) && !clock.Until.Before(r.Until)
}
