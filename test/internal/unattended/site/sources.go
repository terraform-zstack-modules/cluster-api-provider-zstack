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
	"slices"
	"time"

	core "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	strict "sigs.k8s.io/json"

	g "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	readiness "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/readiness/probe"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	u "github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/unattended"
)

const (
	deliveredEvent = "Delivered"
	ownerRole      = "owner"
	platformSource = "Platform"
)

type workloadSample struct {
	View    cluster.WorkloadReport
	Latest  cluster.ProbeEvidence
	At      time.Time
	Version string
}

func decodeSource(raw []byte, x any) bool {
	unknown, err := strict.UnmarshalStrict(raw, x)
	return len(raw) > 0 && err == nil && len(unknown) == 0
}

// Compare the independent workload projection with the latest protected
// probe at each step. Never search for a previous successful round.
func (r *observationRun) readProbe(ctx context.Context, o Observation) error {
	if !digest.MatchString(o.Origin) {
		return ErrObservation
	}
	var s workloadSample
	raw, err := read(r.source, o.Origin[7:])
	m := o.Actual
	if err != nil || u.Digest(raw) != o.Origin || !decodeSource(raw, &s.View) || string(s.View.ClusterUID) != m.Cluster || s.View.Workers != int(m.Workers) ||
		s.View.Version != r.boot.Spec.KubernetesVersion || r.probeJournal == "" || o.SystemUID == "" {
		return ErrObservation
	}
	var cm core.ConfigMap
	key := client.ObjectKey{Namespace: r.probeJournal, Name: fmt.Sprintf("probe-%x", sha256.Sum256([]byte(m.Cluster)))}
	if r.api.Get(ctx, key, &cm) != nil || cm.DeletionTimestamp != nil || cm.ResourceVersion == "" || cm.UID == "" {
		return ErrObservation
	}
	var head struct {
		System   string
		Latest   cluster.ProbeEvidence
		Receipts []readiness.Receipt
	}
	if !decodeSource([]byte(cm.Data["attempt"]), &head) || head.System != string(o.SystemUID) {
		return ErrObservation
	}
	s.At, s.Latest, s.Version = time.Now().UTC(), head.Latest, cm.ResourceVersion
	want := cluster.ProbePassed
	if m.Workers == 1 {
		want = cluster.ProbeDegraded
	}
	if s.Latest.Reason(s.View, s.At, time.Minute) != want {
		return ErrObservation
	}
	for _, old := range r.probes {
		if old.Latest.Round == s.Latest.Round {
			return ErrObservation
		}
	}
	r.probes = append(r.probes, s)
	return nil
}

type gatewayEvent struct {
	At                time.Time
	Method, RefSHA256 string
	Allowed           bool
}

type sessionAudit struct {
	Events                                                         []gatewayEvent
	Dispatched, DeniedIssue, Unactivated, DeniedExecute, Abandoned int
	FirstGrant, LastRevoke                                         time.Time
}

// A request can lose its authorization before dispatch. Keep every such
// event and require explicit revocation and inspection of the original ref.
// Once Dispatch is present, only a complete successful sequence qualifies.
func (audit *sessionAudit) group(events []gatewayEvent) bool {
	match := func(methods ...string) bool {
		if len(events) != len(methods) {
			return false
		}
		for i, want := range methods {
			name := events[i].Method
			if name == "" || name[0] == '!' {
				return false
			}
			if !events[i].Allowed {
				name = "!" + name
			}
			if name != want || i > 0 && events[i].At.Before(events[i-1].At) {
				return false
			}
		}
		return true
	}
	switch {
	case match("Issue", "Activate", "Dispatch", "ExitReadback", "Execute", "Revoke", "Inspect"):
		grant, revoke := events[0].At, events[5].At
		if audit.FirstGrant.IsZero() || grant.Before(audit.FirstGrant) {
			audit.FirstGrant = grant
		}
		if revoke.After(audit.LastRevoke) {
			audit.LastRevoke = revoke
		}
		audit.Dispatched++
	case match("!Issue", "Revoke", "Inspect"):
		audit.DeniedIssue++
	case match("Issue", "Revoke", "Inspect"):
		audit.Unactivated++
	case match("Issue", "Activate", "!Execute", "Revoke", "Inspect"):
		audit.DeniedExecute++
	case match("Issue", "Activate", "Abandon", "Revoke", "Inspect"):
		// Only an explicit server observation proves the activated loan
		// was unused. A missing Execute event alone proves nothing.
		audit.Abandoned++
	default:
		return false
	}
	return true
}

func sessions(raw []byte, row u.Attempt) (*sessionAudit, error) {
	groups := map[string][]gatewayEvent{}
	audit := new(sessionAudit)
	lines := bytes.Split(raw, []byte{'\n'})
	if len(lines) < 2 || len(lines[len(lines)-1]) != 0 {
		return nil, ErrObservation
	}
	for _, line := range lines[:len(lines)-1] {
		var e struct {
			At                time.Time
			Method, RefSHA256 string
			Allowed           *bool
		}
		if !decodeSource(line, &e) || e.Allowed == nil || !digest.MatchString("sha256:"+e.RefSHA256) || e.At.Location() != time.UTC || e.At.Before(row.Cold) || e.At.After(row.Until) {
			return nil, ErrObservation
		}
		item := gatewayEvent{At: e.At, Method: e.Method, RefSHA256: e.RefSHA256, Allowed: *e.Allowed}
		groups[e.RefSHA256] = append(groups[e.RefSHA256], item)
		audit.Events = append(audit.Events, item)
	}
	for _, group := range groups {
		if !audit.group(group) {
			return nil, ErrObservation
		}
	}
	if audit.Dispatched == 0 {
		return nil, ErrObservation
	}
	return audit, nil
}

func (audit *sessionAudit) matches(events []u.Event) bool {
	found := map[string]bool{}
	for _, event := range events {
		want := map[string]time.Time{"Grant": audit.FirstGrant, "Revoke": audit.LastRevoke}
		if at, ok := want[event.Action]; ok {
			if found[event.Action] || !event.At.Equal(at) {
				return false
			}
			found[event.Action] = true
		}
	}
	return len(found) == 2
}

func (r *observationRun) downloads(p u.Plan, row u.Attempt) ([]delivery.AccessEvent, error) {
	var result []delivery.AccessEvent
	req := delivery.AccessRequest{Kind: workloadKind, Tenant: r.boot.Key.Namespace, Namespace: r.boot.Key.Namespace, Name: r.boot.Key.Name, Project: p.Project, ClusterUID: r.probes[0].View.ClusterUID}
	b, _ := json.Marshal(req)
	target := u.Digest(b)
	for _, role := range []string{"foreign", ownerRole} {
		raw, err := read(r.exchange, row.ID+"."+role+".audit")
		if err != nil {
			return nil, ErrObservation
		}
		lines := bytes.Split(raw, []byte{'\n'})
		expected := []string{"Denied"}
		if role == ownerRole {
			expected = []string{"Authorized", deliveredEvent, "Authorized", deliveredEvent}
		}
		if len(lines) != len(expected)+1 || len(lines[len(expected)]) != 0 {
			return nil, ErrObservation
		}
		for i, want := range expected {
			var e delivery.AccessEvent
			if !decodeSource(lines[i], &e) || e.Target != target || e.ID == "" || e.Result != want || e.Time.Before(row.From) || e.Time.After(row.Until) ||
				role == ownerRole && i >= 2 && e.Principal != p.Owner {
				return nil, ErrObservation
			}
			result = append(result, e)
		}
	}
	if !accessSequence(result, p.Owner) {
		return nil, ErrObservation
	}
	return result, nil
}

func accessSequence(events []delivery.AccessEvent, owner string) bool {
	if len(events) != 5 || !digest.MatchString(owner) {
		return false
	}
	seen := map[string]bool{}
	for i, event := range events {
		if event.Time.Location() != time.UTC || i > 0 && event.Time.Before(events[i-1].Time) {
			return false
		}
		if i == 2 || i == 4 {
			first := events[i-1]
			if first.ID != event.ID || first.Principal != event.Principal {
				return false
			}
			continue
		}
		// The trusted reader confirms a foreign SSR and an original Forbidden
		// before exit 3. A pre-broker denial may have no application principal.
		if event.ID == "" || seen[event.ID] || ((i != 0 || event.Principal != "") && !digest.MatchString(event.Principal)) || seen[event.Principal] {
			return false
		}
		seen[event.ID], seen[event.Principal] = true, true
	}
	return events[4].Principal == owner
}

type nativeVM struct {
	UUID  string `json:"uuid"`
	State string `json:"state"`
	Date  string `json:"lastOpDate"`
}
type nativeRoot struct {
	UUID   string `json:"uuid"`
	Type   string `json:"type"`
	Status string `json:"status"`
}
type nativeRead struct {
	Before, After nativeVM
	Root          *nativeRoot
	Audits        []NativeAudit
}

func (n nativeRead) bounds(a ActionReceipt, clock string, offset int, scope AuditScope) (Bounds, error) {
	if n.Before != n.After || n.Before.UUID != a.VM || len(n.Audits) == 0 || len(n.Audits) > 256 {
		return Bounds{}, ErrObservation
	}
	if a.Action == g.RetireVM && (n.Root == nil || n.Root.UUID != a.Root || n.Root.Type != "Root" || n.Root.Status != "Deleted") {
		return Bounds{}, ErrObservation
	}
	var hit NativeAudit
	for _, entry := range n.Audits {
		if !scope.allows(a.Account, entry.Account) {
			return Bounds{}, ErrObservation
		}
		if entry.Request == a.Task {
			if hit.ID != 0 || !entry.matches(a, scope) {
				return Bounds{}, ErrObservation
			}
			hit = entry
		}
	}
	state := StateTime{VM: n.Before.UUID, State: n.Before.State, LastOpDate: n.Before.Date, Task: a.Task, Clock: clock, OffsetMinutes: offset}
	result, err := BoundsFor(a, hit, state, clock, scope)
	if err != nil {
		return Bounds{}, err
	}
	for _, entry := range n.Audits {
		if entry.VM != a.VM || entry.Request != a.Task && entry.CreateTime >= result.State.UnixMilli() {
			return Bounds{}, ErrObservation
		}
	}
	return result, nil
}

type pair struct {
	Receipt  ActionReceipt
	Original nativeRead
	Limits   Bounds
}

func (r *observationRun) offset(row u.Attempt) (int, error) {
	if !digest.MatchString(row.Clock.Snapshot) {
		return 0, ErrObservation
	}
	var clock struct {
		Platform, Manager, Authority string
		OffsetMinutes                *int
		From, Until                  time.Time
	}
	raw, err := read(r.source, row.Clock.Snapshot[7:])
	if err != nil || u.Digest(raw) != row.Clock.Snapshot || !decodeSource(raw, &clock) || clock.OffsetMinutes == nil ||
		clock.Platform != row.Clock.Platform || clock.Manager != row.Clock.Manager || clock.Authority != row.Clock.Authority ||
		!clock.From.Equal(row.Clock.From) || !clock.Until.Equal(row.Clock.Until) {
		return 0, ErrObservation
	}
	return *clock.OffsetMinutes, nil
}

func (b Binding) auditScope(p u.Plan) (AuditScope, error) {
	conn := b.Connection
	if conn.Platform != p.Platform || conn.ID() != p.ConnectionID || conn.Project != p.Project {
		return AuditScope{}, ErrObservation
	}
	return AuditScope{Platform: p.Platform, Owner: conn.AccountUUID, Automation: p.Automation}, nil
}

func (r *observationRun) pairs(p u.Plan, row u.Attempt, events []u.Event, platform bool) ([]pair, error) {
	scope, e := r.binding.auditScope(p)
	if e != nil {
		return nil, e
	}
	offset, err := r.offset(row)
	if len(r.actions) != 16 || err != nil {
		return nil, ErrObservation
	}
	seen := map[string]bool{}
	result := make([]pair, 0, len(r.actions))
	for _, e := range events {
		if platform && e.Action == "Recheck" || !platform && e.Action != "Visible" {
			continue
		}
		a, ok := r.actions[e.Operation]
		if !ok || a.VM != e.Target || a.RequestUID != row.RequestUID || a.ClusterUID != row.ClusterUID || a.InfrastructureUID != row.InfrastructureUID ||
			!slices.ContainsFunc(row.Members, func(m u.Member) bool { return m.MachineUID == a.MachineUID && m.VMUUID == a.VM && m.RootUUID == a.Root }) {
			return nil, ErrObservation
		}
		if platform && (string(a.Action) != e.Action || seen[e.Operation]) {
			return nil, ErrObservation
		}
		if seen[e.Operation] {
			if e.At.Before(a.VisibleAt) {
				return nil, ErrObservation
			}
			continue
		}
		seen[e.Operation] = true
		data, err := read(r.source, row.ID+"."+a.Operation+".native.json")
		rec := pair{Receipt: a}
		if err != nil || !decodeSource(data, &rec.Original) {
			return nil, ErrObservation
		}
		rec.Limits, err = rec.Original.bounds(a, row.Clock.Snapshot, offset, scope)
		if err != nil || platform && !e.At.Equal(rec.Limits.State) || !platform && !e.At.Equal(a.VisibleAt) {
			return nil, ErrObservation
		}
		result = append(result, rec)
	}
	if len(result) != len(r.actions) {
		return nil, ErrObservation
	}
	return result, nil
}

func (r *observationRun) verifySource(p u.Plan, row u.Attempt, c u.Capture, raw []byte) ([]byte, error) {
	if len(r.probes) != 3 {
		return nil, ErrObservation
	}
	var evidence any
	switch c.Source {
	case platformSource, "Management":
		result, err := r.pairs(p, row, c.Events, c.Source == platformSource)
		if err != nil {
			return nil, err
		}
		evidence = result
	case "Network", "Workload":
		evidence = r.probes
	case "Gateway":
		log, err := read(r.source, row.ID+".events.jsonl")
		if err != nil {
			return nil, ErrObservation
		}
		refs, err := sessions(log, row)
		if err != nil || !refs.matches(c.Events) {
			return nil, ErrObservation
		}
		access, err := r.downloads(p, row)
		if err != nil {
			return nil, err
		}
		evidence = struct {
			Sessions  *sessionAudit
			Downloads []delivery.AccessEvent
		}{refs, access}
	case "Inventory":
		evidence = row.Recovery
	case "Login":
		if len(c.Events) != 0 || c.Events == nil || c.Before == nil || c.After == nil || *c.After != *c.Before {
			return nil, ErrObservation
		}
		return raw, nil
	default:
		return nil, ErrObservation
	}
	return json.Marshal(struct {
		Stream   []byte
		Readback any
	}{raw, evidence})
}
