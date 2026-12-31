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
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	u "github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/unattended"
)

type recorder struct {
	run                                    u.Run
	fault                                  string
	reservations, boots, captures, commits int
}

func (r *recorder) Read(context.Context) (u.Run, error) { return r.run, nil }
func (r *recorder) Reserve(context.Context, u.Checkpoint, string) error {
	r.reservations++
	if r.fault == "pending" {
		return ErrUnconfirmed
	}
	return nil
}
func (r *recorder) Capture(ctx context.Context, id string, _ Milestone, err error) (u.Attempt, error) {
	r.captures++
	if ctx.Err() != nil || !errors.Is(err, ErrObservation) {
		return u.Attempt{}, ErrChanged
	}
	now := time.Now().UTC()
	pin := u.Digest([]byte("retained"))
	row := u.Attempt{ID: id, Kind: normalKind, Outcome: "Blocked", Failure: missingAudit, Cold: now.Add(-time.Second * 3), From: now.Add(-time.Second * 2), Until: now, Members: []u.Member{}, Recovery: u.Closure{Recycled: []u.Recycled{}, VerifiedAt: now, Policy: "Delay", Audit: u.Digest([]byte(id)), RetainedBefore: pin, RetainedAfter: pin, Expunged: new(int), Pending: new(int), Unexplained: new(int)}}
	switch r.fault {
	case "false success":
		row.Outcome = "Passed"
	case "wrong id":
		row.ID = "changed"
	case testResidual:
		*row.Recovery.Pending = 1
	}
	return row, nil
}
func (r *recorder) Commit(_ context.Context, prev u.Checkpoint, _ string, next u.Run) error {
	r.commits++
	if r.run.Checkpoint != prev || r.fault == "commit" {
		return ErrUnconfirmed
	}
	r.run = next
	return nil
}

func fixturePlan() u.Plan {
	hash := func(s string) string { return u.Digest([]byte(s)) }
	return u.Plan{Schema: u.Schema, Platform: "cloud", ServerVersion: "5.7.0", SDK: "v0.0.10", Kubernetes: "v1.37.4", Endpoint: "ExternalTCP",
		Candidate: hash("candidate"), Manager: hash("manager"), Node: hash("node"), Template: hash("template"),
		SiteUID: "10000000-0000-4000-b000-000000000001", ConnectionID: "conn", Project: "test", Owner: hash("owner"), Automation: hash("auto"), Reviewer: hash("review"),
		PlatformClock: hash("pc"), ManagerClock: hash("mc"), ClockAuthority: hash("clock"), From: time.Now().UTC().Add(-time.Minute), Until: time.Now().UTC().Add(time.Minute), Allowed: u.Allowed()}
}
func TestCampaignStopsAtUnconfirmedAttempt(t *testing.T) {
	p := fixturePlan()
	ledger := u.Ledger{Plan: p}
	raw, err := json.Marshal(ledger)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		fault  string
		want   error
		events [4]int
	}{
		{"stale", u.ErrLedger, [4]int{}}, {"pending", ErrUnconfirmed, [4]int{1}},
		{"false success", u.ErrEvidence, [4]int{1, 1, 1}}, {"wrong id", u.ErrEvidence, [4]int{1, 1, 1}}, {testResidual, u.ErrEvidence, [4]int{1, 1, 1}},
		{"commit", ErrUnconfirmed, [4]int{1, 1, 1, 1}}, {"failed", ErrAttempt, [4]int{1, 1, 1, 1}},
	} {
		t.Run(tc.fault, func(t *testing.T) {
			r := &recorder{fault: tc.fault, run: u.Run{Ledger: raw, Checkpoint: ledger.Checkpoint(), Archive: func(string) ([]byte, error) { return nil, u.ErrEvidence }}}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			c := Campaign{Recorder: r, Candidate: p.Candidate, Platform: p.Platform, NewID: func() string { return "10000000-0000-4000-b000-000000000002" }, ColdStart: func(context.Context, u.Plan, string) (Session, error) {
				r.boots++
				cancel()
				return Session{}, errors.New("private details")
			}}
			prev := r.run.Checkpoint
			if tc.fault == "stale" {
				prev.Count++
			}
			_, err := c.Run(ctx, prev)
			if !errors.Is(err, tc.want) || tc.events != [4]int{r.reservations, r.boots, r.captures, r.commits} {
				t.Fatalf("unexpected %v %d %d %d %d", err, r.reservations, r.boots, r.captures, r.commits)
			}
			if tc.fault == "failed" && r.run.Checkpoint.Count != 1 {
				t.Fatal("failure missing")
			}
		})
	}
}
