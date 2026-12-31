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
	"cmp"
	"slices"
	"time"

	"k8s.io/apimachinery/pkg/types"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

const (
	coldStart    = "ColdStart"
	baselineRead = "BaselineRead"
	recheck      = "Recheck"
	submit       = "Submit"
	up           = "ScaleToThree"
	down         = "ScaleToOne"
	remove       = "Delete"
	create       = "CreateVM"
	retire       = "RetireVM"
	visible      = "Visible"
	clean        = "BothCopiesAbsent"
	stop         = "StopVM"
	start        = "StartVM"
	closeOut     = "Reconciled"
)

func Allowed() []Rule {
	return []Rule{
		{inventory, observer, coldStart, read}, {inventory, observer, baselineRead, read},
		{management, user, submit, write}, {management, user, "Query", read}, {management, user, up, write}, {management, user, down, write}, {management, user, remove, write},
		{management, controller, "Register", write}, {management, controller, "Endpoint", write}, {management, observer, visible, read},
		{platform, controller, create, write}, {platform, controller, retire, write}, {platform, controller, stop, write}, {platform, controller, start, write},
		{platform, observer, recheck, read}, {gateway, controller, "Grant", write}, {gateway, controller, "Revoke", write},
		{gateway, user, "Access", read}, {gateway, observer, "ForeignDenied", read},
		{workload, controller, "InstallCNI", write}, {workload, observer, clean, read},
		{workload, observer, "Ready1+2", read}, {workload, observer, "Ready1+3", read}, {workload, observer, "SingleWorker", read},
		{network, observer, "PodIP", read}, {network, observer, "ClusterIP", read}, {network, observer, "DNS", read},
		{inventory, observer, closeOut, read},
	}
}

type observation struct {
	Event
	source string
}

// SummaryDigest binds the independently captured stream to the attempt's
// identity, clock and inventory. Source digests are added after capture.
func SummaryDigest(r Attempt) string { r.Sources = nil; return fingerprint(r) }

func (h *history) events(r Attempt) ([]observation, bool) {
	required := map[string]bool{management: true, platform: true, gateway: true, workload: true, network: true, login: true, inventory: true}
	if len(r.Sources) > len(required) {
		return nil, false
	}
	var out []observation
	for _, pin := range r.Sources {
		if !h.fresh(sha, pin) {
			return nil, false
		}
		raw, err := h.archive(pin)
		var capture Capture
		if err != nil || len(raw) > 16<<20 || Digest(raw) != pin || !decode(raw, &capture) || !required[capture.Source] ||
			!h.fresh(sha, capture.OriginDigest) || capture.SiteUID != h.plan.SiteUID || capture.Plan != h.checkpoint.Plan || capture.Platform != h.plan.Platform ||
			capture.Kind != r.Kind || capture.AttemptUID != r.ID || capture.Summary != SummaryDigest(r) {
			return nil, false
		}
		delete(required, capture.Source)
		if r.Outcome != passed {
			continue
		}
		if !capture.complete(r) {
			return nil, false
		}
		for _, e := range capture.Events {
			if (e.Action == start || e.Action == stop) && !h.fresh(uuid, e.Operation) {
				return nil, false
			}
			out = append(out, observation{e, capture.Source})
		}
	}
	if r.Outcome != passed {
		return nil, len(required) == 0 || r.Failure == "MissingAudit"
	}
	if len(required) != 0 || len(out) == 0 {
		return nil, false
	}
	slices.SortFunc(out, func(a, b observation) int { return cmp.Compare(a.Position, b.Position) })
	last := r.Cold
	for i, e := range out {
		if e.Position != i+1 || e.At.Before(last) || !h.plan.approved(e) {
			return nil, false
		}
		last = e.At
	}
	return boundary(out, r)
}

// The independently observed cold boot starts audit coverage. Before the
// tenant submission, only site inventory snapshots are permitted.
func boundary(events []observation, r Attempt) ([]observation, bool) {
	if events[0].Action != coldStart || !events[0].At.Equal(r.Cold) {
		return nil, false
	}
	for i, e := range events {
		if !e.At.Before(r.From) {
			return events[i:], true
		}
		if e.Target != r.ManagerUID || e.Operation != "" || i > 0 && e.Action != baselineRead {
			return nil, false
		}
	}
	return nil, false
}

func (capture Capture) complete(r Attempt) bool {
	if !utc(capture.From) || !utc(capture.Until) || capture.From.After(r.Cold) || capture.Until.Before(r.Until) ||
		capture.Events == nil || capture.After == nil || capture.Before == nil || *capture.After < *capture.Before || *capture.After-*capture.Before != uint64(len(capture.Events)) {
		return false
	}
	pos := 0
	for i, e := range capture.Events {
		if e.Cursor != *capture.Before+uint64(i)+1 || e.Position <= pos || !utc(e.At) || e.At.Before(r.Cold) || e.At.After(r.Until) {
			return false
		}
		pos = e.Position
	}
	return true
}

func (p Plan) approved(e observation) bool {
	role := ""
	switch e.Principal {
	case p.Owner:
		role = user
	case p.Automation:
		role = controller
	case p.Reviewer:
		role = observer
	default:
		return false
	}
	return slices.Contains(p.Allowed, Rule{e.source, role, e.Action, e.Verb})
}

type progress struct {
	step     map[string]int
	machines map[string]Member
	samples  []delivery.ActionEvent
	ops      map[string]string
}

func journey(r Attempt, events []observation) ([]time.Duration, bool) {
	if len(r.Members) != 4 || events[0].Action != submit || !events[0].At.Equal(r.From) ||
		events[len(events)-1].Action != closeOut || !r.Recovery.VerifiedAt.Equal(r.Until) {
		return nil, false
	}
	p := progress{step: map[string]int{}, machines: map[string]Member{}, ops: map[string]string{}}
	for i, m := range r.Members {
		if i == 0 && m.Role != "ControlPlane" || i != 0 && m.Role != "Worker" {
			return nil, false
		}
		p.machines[m.VMUUID] = m
	}
	for _, e := range events {
		if e.Target == r.RequestUID {
			if e.Operation != "" || e.Action == visible || e.source == platform || e.Action == clean || e.Action == coldStart || e.Action == baselineRead {
				return nil, false
			}
			if e.Action != "Query" {
				if p.step[e.Action] != 0 {
					return nil, false
				}
				p.step[e.Action] = e.Position
			}
		} else if !p.machine(e, r.ClusterUID) {
			return nil, false
		}
	}
	if !events[len(events)-1].At.Equal(r.Until) || !p.ordered(r.Members) {
		return nil, false
	}
	stats, err := delivery.Summarize(types.UID(r.ClusterUID), p.samples)
	if err != nil || stats.Missing != 0 || stats.Incomparable != 0 || stats.Over60 != 0 || stats.Valid != len(p.ops) {
		return nil, false
	}
	delays := make([]time.Duration, 0, stats.Valid)
	for _, sample := range stats.Samples {
		delays = append(delays, sample.FirstVisible.Sub(sample.CompletedAt))
	}
	return delays, true
}

func (p *progress) machine(e observation, cluster string) bool {
	m, ok := p.machines[e.Target]
	if !ok {
		return false
	}
	sample := delivery.ActionEvent{ClusterUID: types.UID(cluster), OperationID: e.Operation, Comparable: true}
	key := e.Action + m.VMUUID
	switch e.Action {
	case recheck, visible:
		if e.Action == recheck && (e.Operation == m.CreateID || e.Operation == vm.RetireOperation(c.Operation{ID: m.CreateID}).ID) {
			return true
		}
		if p.ops[e.Operation] != m.VMUUID {
			return false
		}
		if e.Action == recheck {
			return true
		}
		sample.VisibleAt = e.At
	case create, retire, start, stop:
		if p.step[key] != 0 || p.ops[e.Operation] != "" {
			return false
		}
		if e.Action == create && e.Operation != m.CreateID || e.Action == retire && e.Operation != vm.RetireOperation(c.Operation{ID: m.CreateID}).ID ||
			(e.Action == start || e.Action == stop) && !valid(uuid, e.Operation) {
			return false
		}
		sample.CompletedAt = e.At
		p.ops[e.Operation] = m.VMUUID
		p.step[key] = e.Position
	case clean:
		if e.Operation != "" || p.step[key] != 0 {
			return false
		}
		p.step[key] = e.Position
		return true
	default:
		return false
	}
	p.samples = append(p.samples, sample)
	return true
}

func (p progress) before(actions ...string) bool {
	last := 0
	for _, k := range actions {
		if p.step[k] <= last {
			return false
		}
		last = p.step[k]
	}
	return true
}

// Independent controller operations may overlap. Only causal edges are
// ordered. Members are CP, the two initial workers, then the added worker.
func (p progress) ordered(members []Member) bool {
	if !p.before(submit, "Endpoint", "InstallCNI", "Ready1+2", up, "Ready1+3", down, "SingleWorker", remove, "Revoke", closeOut) ||
		!p.before(submit, "Grant", "Ready1+2") || !p.before("Ready1+2", "Access", up) || !p.before("Ready1+2", "ForeignDenied", up) {
		return false
	}
	for _, path := range []string{"PodIP", "ClusterIP", "DNS"} {
		if !p.before("Ready1+2", path, up) {
			return false
		}
	}
	removed := 0
	for i, m := range members {
		id := m.VMUUID
		from, to := "Endpoint", "Ready1+2"
		if i == 3 {
			from, to = up, "Ready1+3"
		}
		if !p.before(from, create+id, clean+id, to) || !p.before("Grant", create+id) || !p.before("Register", create+id) || !p.before(create+id, stop+id, start+id, clean+id) {
			return false
		}
		if i == 0 && !p.before(create+id, "InstallCNI") {
			return false
		}
		if i != 0 && p.before(down, retire+id, "SingleWorker") {
			removed++
		} else if !p.before(remove, retire+id, "Revoke") {
			return false
		}
	}
	return removed == 2
}
