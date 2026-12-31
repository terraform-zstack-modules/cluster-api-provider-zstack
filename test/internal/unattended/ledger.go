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

// Package unattended records and replays the v0.3 journey independently of
// campaign's sealed v0.2 file format. Inputs cannot launch commands.
package unattended

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	strict "sigs.k8s.io/json"
)

const (
	Schema     = "capz-unattended/v1"
	cloud      = "cloud"
	virt       = "zsvirt"
	passed     = "Passed"
	normal     = "Normal"
	management = "Management"
	platform   = "Platform"
	workload   = "Workload"
	login      = "Login"
	gateway    = "Gateway"
	network    = "Network"
	inventory  = "Inventory"
	user       = "User"
	controller = "Controller"
	observer   = "Observer"
	write      = "Write"
	read       = "Read"
)

var (
	ErrLedger     = errors.New("invalid journey ledger")
	ErrEvidence   = errors.New("journey evidence rejected")
	ErrIncomplete = errors.New("insufficient consecutive journeys or latency samples")
	ErrShared     = errors.New("platform evidence not independent")
	uid           = regexp.MustCompile("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
	uuid          = regexp.MustCompile("^[0-9a-f]{32}$")
	sha           = regexp.MustCompile("^sha256:[0-9a-f]{64}$")
	version       = regexp.MustCompile("^v?[0-9]+([.][0-9]+){2,3}$")
)

func Digest(raw []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) }
func fingerprint(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return Digest(b)
}
func valid(pattern *regexp.Regexp, x string) bool {
	return pattern.MatchString(x) && strings.Trim(strings.TrimPrefix(x, "sha256:"), "0-") != ""
}
func decode(raw []byte, v any) bool {
	if len(raw) == 0 || len(raw) > 16<<20 {
		return false
	}
	problems, err := strict.UnmarshalStrict(raw, v)
	return err == nil && len(problems) == 0
}
func utc(t time.Time) bool { return !t.IsZero() && t.Location() == time.UTC }

// Plan is externally approved before the first attempt. The candidate digest
// commits to the entire index, including both import mappings.
type Plan struct {
	Schema, Platform, ServerVersion, SDK, Kubernetes, Endpoint string
	Candidate, Manager, Node, Template                         string
	SiteUID, ConnectionID, Project                             string
	Owner, Automation, Reviewer                                string
	PlatformClock, ManagerClock, ClockAuthority                string
	From, Until                                                time.Time
	Allowed                                                    []Rule
}
type Rule struct{ Source, Role, Action, Verb string }

func (p Plan) valid() bool {
	if p.Schema != Schema || p.Platform != cloud && p.Platform != virt ||
		!version.MatchString(p.ServerVersion) || !version.MatchString(p.SDK) || !version.MatchString(p.Kubernetes) ||
		p.Endpoint != "KubeVIP" && p.Endpoint != "ExternalTCP" || !valid(uid, p.SiteUID) ||
		strings.TrimSpace(p.ConnectionID) == "" || strings.TrimSpace(p.Project) == "" ||
		!utc(p.From) || !utc(p.Until) || !p.From.Before(p.Until) || !slices.Equal(p.Allowed, Allowed()) {
		return false
	}
	seen := map[string]bool{}
	for _, v := range []string{p.Candidate, p.Manager, p.Node, p.Template, p.Owner, p.Automation, p.Reviewer, p.PlatformClock, p.ManagerClock, p.ClockAuthority} {
		if !valid(sha, v) || seen[v] {
			return false
		}
		seen[v] = true
	}
	return true
}

// Source files are separately retained. Archive must resolve only opaque
// digests and enforce access controls. Never interpret input as a file path.
type Archive func(digest string) ([]byte, error)
type Event struct {
	Cursor                                     uint64
	Position                                   int
	At                                         time.Time
	Principal, Action, Verb, Target, Operation string
}
type Capture struct {
	Plan, Platform, SiteUID, AttemptUID, Kind, Source, OriginDigest, Summary string
	From, Until                                                              time.Time
	Before, After                                                            *uint64
	Events                                                                   []Event
}

type Clock struct {
	Authority, Platform, Manager, Snapshot string
	From, Until                            time.Time
	Comparison                             string
}
type Member struct {
	Role, MachineUID, NodeUID, VMUUID, RootUUID, CreateID string
}
type Recycled struct{ VMUUID, RootUUID, VMState, RootState string }
type Closure struct {
	VerifiedAt                                   time.Time
	Policy, Audit, RetainedBefore, RetainedAfter string
	Recycled                                     []Recycled
	Pending, Unexplained, Expunged               *int
}
type Attempt struct {
	ID, Kind, Outcome, Failure                                         string
	Cold, From, Until                                                  time.Time
	ManagerUID, BootUID, RebootUID, CloneUID                           string
	RequestUID, ClusterUID, InfrastructureUID                          string
	Clock                                                              Clock
	Sources                                                            []string
	Members                                                            []Member
	Recovery                                                           Closure
	PublicPulls, PublicDependencies, AdditionalCache, ExtraTolerations *int
}
type entry struct {
	Number             int
	Previous, RetryFor string
	Attempt            Attempt
}
type Ledger struct {
	Plan    Plan
	Entries []entry
}

// Checkpoint is retained outside the ledger by an independent recorder.
type Checkpoint struct {
	Plan, Head string
	Count      int
}

func (l Ledger) Checkpoint() Checkpoint {
	p := Checkpoint{Plan: fingerprint(l.Plan), Count: len(l.Entries)}
	if p.Count > 0 {
		p.Head = fingerprint(l.Entries[p.Count-1])
	}
	return p
}

// Append attaches an attempt, including failed recovery information, to the
// externally held checkpoint. Recording a row is not a successful replay.
func (l *Ledger) Append(previous Checkpoint, r Attempt) (Checkpoint, error) {
	if !l.Plan.valid() || previous != l.Checkpoint() || previous.Count >= 128 || !valid(uid, r.ID) {
		return Checkpoint{}, ErrLedger
	}
	row := entry{Number: previous.Count + 1, Previous: previous.Plan, Attempt: r}
	if previous.Count > 0 {
		row.Previous = previous.Head
		last := l.Entries[previous.Count-1].Attempt
		if last.Outcome != passed {
			row.RetryFor = last.ID
		}
	}
	// Do not retain caller-owned slices or counter pointers.
	raw, err := json.Marshal(row)
	var snapshot entry
	if err != nil || !decode(raw, &snapshot) {
		return Checkpoint{}, ErrLedger
	}
	l.Entries = append(l.Entries, snapshot)
	return l.Checkpoint(), nil
}
