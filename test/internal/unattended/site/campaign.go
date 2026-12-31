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
	"slices"
	"time"

	strict "sigs.k8s.io/json"

	u "github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/unattended"
)

const (
	virtPlatform  = "zsvirt"
	cloudPlatform = "cloud"
	passed        = "Passed"
)

// Recorder is independent of the management instance. Reserve must durably
// mark the checkpoint pending before cold boot; it rejects another pending
// reservation even if its caller has timed out. Capture preserves original
// material, including incomplete cleanup, before returning the summary.
// Commit atomically advances the reserved checkpoint and releases it.
type Recorder interface {
	Read(context.Context) (u.Run, error)
	Reserve(context.Context, u.Checkpoint, string) error
	Capture(context.Context, string, Milestone, error) (u.Attempt, error)
	Commit(context.Context, u.Checkpoint, string, u.Run) error
}

type Session struct {
	Journey Journey
	Resolve func(context.Context, Milestone) (Access, error)
}

type Campaign struct {
	Platform, Candidate string
	Recorder            Recorder
	ColdStart           func(context.Context, u.Plan, string) (Session, error)
	NewID               func() string
}

var ErrAttempt = errors.New("attempt did not pass; inspect independent record before resuming")

// Run stops at the first failed or ambiguous attempt. A new invocation
// needs the externally retained checkpoint, including any failed rows.
// No failed write, boot, reservation or commit is retried here.
func (c Campaign) Run(ctx context.Context, previous u.Checkpoint) (u.Report, error) {
	deadline, ok := ctx.Deadline()
	if !ok || c.Recorder == nil || c.ColdStart == nil || c.NewID == nil || !digest.MatchString(c.Candidate) || (c.Platform != cloudPlatform && c.Platform != virtPlatform) {
		return u.Report{}, u.ErrLedger
	}
	for ctx.Err() == nil {
		run, err := c.Recorder.Read(ctx)
		var l u.Ledger
		if err != nil || run.Archive == nil || run.Checkpoint != previous || len(run.Ledger) > 16<<20 {
			return u.Report{}, u.ErrLedger
		}
		unknown, err := strict.UnmarshalStrict(run.Ledger, &l)
		if err != nil || len(unknown) > 0 || l.Checkpoint() != previous || l.Plan.Candidate != c.Candidate || l.Plan.Platform != c.Platform {
			return u.Report{}, u.ErrLedger
		}
		if previous.Count > 0 {
			report, err := u.Verify(run, c.Platform)
			if !errors.Is(err, u.ErrIncomplete) {
				return report, err
			}
		}
		id := c.NewID()
		// Append to a copy first, using the original ledger validator before
		// reserving any resources. Never publish this provisional row.
		preflight := l
		if _, err := preflight.Append(previous, u.Attempt{ID: id}); err != nil || time.Now().Before(l.Plan.From) || deadline.After(l.Plan.Until) {
			return u.Report{}, u.ErrLedger
		}
		for _, row := range l.Entries {
			if row.Attempt.ID == id {
				return u.Report{}, u.ErrLedger
			}
		}
		if c.Recorder.Reserve(ctx, previous, id) != nil {
			return u.Report{}, ErrUnconfirmed
		}
		previous, err = c.attempt(ctx, l, previous, id, run.Archive)
		if err != nil {
			return u.Report{}, err
		}
	}
	return u.Report{}, ctx.Err()
}

func (c Campaign) attempt(ctx context.Context, l u.Ledger, prev u.Checkpoint, id string, archive u.Archive) (u.Checkpoint, error) {
	plan := l.Plan
	plan.Allowed = slices.Clone(plan.Allowed)
	session, err := c.ColdStart(ctx, plan, id)
	var m Milestone
	if err != nil || session.Resolve == nil || session.Journey.Spec.KubernetesVersion != l.Plan.Kubernetes {
		err = ErrObservation
	} else {
		m, err = Normal(ctx, session.Journey, func(ctx context.Context, m Milestone) (Access, error) {
			a, e := session.Resolve(ctx, m)
			if e != nil || a.Project != l.Plan.Project {
				return Access{}, ErrObservation
			}
			return a, nil
		})
	}
	// Cancellation stops requester operations, never the independent audit.
	// Failure to reconcile leaves the reservation fenced, without a timeout waiver.
	audit, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	row, readErr := c.Recorder.Capture(audit, id, m, err)
	if readErr != nil || row.ID != id || (err != nil && row.Outcome == passed) || (m.Request != "" && row.RequestUID != string(m.Request)) || (m.Cluster != "" && (m.Cluster != row.ClusterUID || m.Infrastructure != row.InfrastructureUID)) {
		return prev, u.ErrEvidence
	}
	next, appendErr := l.Append(prev, row)
	if appendErr != nil {
		return prev, appendErr
	}
	raw, marshalErr := json.Marshal(l)
	if marshalErr != nil {
		return prev, u.ErrLedger
	}
	run := u.Run{Ledger: raw, Checkpoint: next, Archive: archive}
	if _, verifyErr := u.Verify(run, c.Platform); verifyErr != nil && !errors.Is(verifyErr, u.ErrIncomplete) {
		return prev, verifyErr
	}
	if c.Recorder.Commit(audit, prev, id, run) != nil {
		return prev, ErrUnconfirmed
	}
	if row.Outcome != passed {
		return next, ErrAttempt
	}
	return next, nil
}
