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

package maintenance

import (
	"context"
	"errors"
	"time"

	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/cleanup"
	gw "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	nv "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/nodeverify"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
)

type Reconciler struct {
	API       client.Client
	Namespace string
	LedgerUID types.UID
	Gateway   *gw.Client
	Publisher cleanup.Publisher
	Resolve   func(context.Context, Machine) (Permit, error)
	Receipt   func(context.Context, gw.Target) (Receipt, error)
	Recovery  func(context.Context, Record) (Recovery, error)
}

type operation struct {
	Reconciler
	journal
	execute    func(context.Context, gw.Command) (gw.Result, error)
	unclaimed  func(context.Context, gw.Target) bool
	publish    func(context.Context, nv.Target) error
	pair       func(context.Context, nv.Target, string) (reg.CleanupFiles, error)
	controller func(context.Context, nv.Target, string) bool
}

// Reconcile returns the durable record. Only Complete represents a historical
// acceptance. The delivery controller still needs a fresh readiness observation.
func (r Reconciler) Reconcile(ctx context.Context, m Machine) (Record, error) {
	p := r.Publisher
	if r.Gateway == nil || r.Resolve == nil || r.Receipt == nil || r.Recovery == nil || p.Verifier == nil || p.Resolve == nil || p.Namespace != r.Namespace {
		return Record{}, ErrDenied
	}
	op := operation{r, journal{r.API, r.Namespace, r.LedgerUID}, r.Gateway.Execute, r.Gateway.PowerUnclaimed, p.Publish, r.files, r.signed}
	return op.step(ctx, m)
}

func (op operation) step(ctx context.Context, m Machine) (Record, error) {
	cm, j, err := op.load(ctx, m)
	if err != nil {
		return Record{}, err
	}
	if j.Phase == "" {
		return op.begin(ctx, cm, m)
	}
	if j.Phase == Complete {
		return j, nil
	}
	if !op.permit(ctx, j.Window, false) {
		return j, ErrDenied
	}
	switch j.Phase {
	case Stopping:
		rec, err := op.read(ctx, j, gw.StopVM)
		if err != nil {
			return j, err
		}
		if !op.permit(ctx, j.Window, true) {
			return j, ErrDenied
		}
		j.StopTask = rec.TaskID
		previous := j
		j.InterruptionObserved = rec.InterruptionObserved
		j.Stopped, j.StartClaimed, j.Phase = rec.ObservedAt.UTC(), time.Now().UTC(), Starting
		return op.write(ctx, cm, previous, j, gw.StartVM, reg.CleanupFiles{})
	case Starting:
		rec, err := op.read(ctx, j, gw.StartVM)
		if err != nil {
			return j, err
		}
		j.StartTask = rec.TaskID
		j.Running, j.Phase = rec.ObservedAt.UTC(), Checking
		if err = op.save(ctx, cm, j); err != nil {
			return Record{}, err
		}
		return j, nil
	case Checking:
		return op.finish(ctx, cm, j)
	}
	return Record{}, ErrLedger
}

func (op operation) begin(ctx context.Context, cm *core.ConfigMap, m Machine) (Record, error) {
	p, err := op.Resolve(ctx, m)
	if err != nil || !p.valid(m) || !p.allows(ctx, true) {
		return Record{}, ErrDenied
	}
	// The machine controller compares its mounted files with the live pair
	// throughout removal. Replacing a usable collection on every reconcile
	// can keep the projection perpetually behind. Only wait on it, never stop.
	prior, priorErr := op.pair(ctx, m.Original, "")
	if priorErr == nil && waitingRemoval(m.Original, prior) {
		return Record{}, ErrEvidence
	}
	since := time.Now()
	if err := op.publish(ctx, m.Original); err != nil {
		if cause := cleanup.Failure(err); cause != nil {
			return Record{}, errors.Join(ErrEvidence, cause)
		}
		return Record{}, ErrEvidence
	}
	pair, err := op.pair(ctx, m.Original, "")
	if err != nil || pair.Guest.ObservedAt.Before(since) || !validPair(m.Original, pair, false) {
		return Record{}, ErrEvidence
	}
	if priorErr == nil && (pair.Guest.AuditID == prior.Guest.AuditID ||
		prior.Grant.Assurance.CollectionID != "" && pair.Grant.Assurance.CollectionID == prior.Grant.Assurance.CollectionID) {
		return Record{}, ErrEvidence
	}
	if !op.permit(ctx, p.Window, true) {
		return Record{}, ErrDenied
	}
	j := Record{Window: p.canonical(), BeforeAudit: pair.Guest.AuditID, StopClaimed: time.Now().UTC(), Phase: Stopping}
	return op.write(ctx, cm, Record{}, j, gw.StopVM, pair)
}

func (op operation) write(ctx context.Context, cm *core.ConfigMap, previous, j Record, action gw.Action, before reg.CleanupFiles) (Record, error) {
	if err := op.save(ctx, cm, j); err != nil {
		return Record{}, err
	}
	bounded, cancel := context.WithDeadline(ctx, j.Closes)
	defer cancel()
	target := j.target(action)
	// Only this invocation knows it has not called Execute. A previous
	// dispatch for the same operation must also be ruled out.
	unsent := func(cause error) (Record, error) {
		if op.unclaimed == nil || !op.unclaimed(ctx, target) {
			return j, cause
		}
		return op.restore(ctx, cm, j, previous, cause)
	}
	if !op.permit(bounded, j.Window, true) {
		return unsent(ErrDenied)
	}
	if action == gw.StopVM {
		pair, err := op.pair(bounded, j.Original, "")
		if err != nil || pair != before || !validPair(j.Original, pair, false) || pair.Guest.AuditID != j.BeforeAudit {
			return unsent(ErrEvidence)
		}
	}
	// An ambiguous response leaves the durable claim intact. No path issues
	// the operation again, including after a crash between save and Execute.
	out, err := op.execute(bounded, gw.Command{Target: target})
	if err == gw.ErrPowerNotDispatched && out == (gw.Result{}) {
		return op.restore(ctx, cm, j, previous, ErrEvidence)
	}
	if out.TaskID != "" && compact.MatchString(out.TaskID) {
		if action == gw.StopVM {
			j.StopTask = out.TaskID
		} else {
			j.StartTask = out.TaskID
		}
		if e := op.save(ctx, cm, j); e != nil {
			return Record{}, e
		}
	}
	if err != nil || out.Outcome != c.Completed && out.Outcome != c.Accepted {
		return j, ErrUnknown
	}
	return j, nil
}

func (op operation) finish(ctx context.Context, cm *core.ConfigMap, j Record) (Record, error) {
	live, err := op.recovered(ctx, j)
	if err != nil {
		return j, err
	}
	t := live.Current
	var pair reg.CleanupFiles
	if j.AfterAudit != "" {
		pair, err = op.pair(ctx, t, j.Original.Subject.BootID)
	}
	// A withdrawal is durable even if the same mounted observation is
	// still within its TTL. Only a new collection can be signed again.
	if live.AuditWithdrawn || j.AfterAudit == "" || err != nil || !validPair(t, pair, true) || pair.Guest.AuditID != j.AfterAudit {
		previous := pair.Grant.Assurance.CollectionID
		since := time.Now()
		if op.publish(ctx, t) != nil {
			return j, ErrEvidence
		}
		pair, err = op.pair(ctx, t, j.Original.Subject.BootID)
		if err != nil || !validPair(t, pair, true) || pair.Guest.ObservedAt.Before(since) || pair.Guest.AuditID == j.BeforeAudit || pair.Guest.AuditID == j.AfterAudit ||
			live.AuditWithdrawn && (pair.Grant.Assurance.CollectionID == "" || pair.Grant.Assurance.CollectionID == previous) {
			return j, ErrEvidence
		}
		j.NewBootID, j.AfterAudit = t.Subject.BootID, pair.Guest.AuditID
		if err = op.save(ctx, cm, j); err != nil {
			return Record{}, err
		}
		return j, nil
	}
	if !live.ProbePassed || live.ControllerAudit != j.AfterAudit || !op.permit(ctx, j.Window, false) || !op.controller(ctx, t, j.AfterAudit) ||
		!time.Now().Before(pair.Guest.ValidUntil) || !time.Now().Before(live.ProbeValidUntil) {
		return j, ErrEvidence
	}
	j.Verified, j.Phase = time.Now().UTC(), Complete
	if err = op.save(ctx, cm, j); err != nil {
		return Record{}, err
	}
	return j, nil
}
