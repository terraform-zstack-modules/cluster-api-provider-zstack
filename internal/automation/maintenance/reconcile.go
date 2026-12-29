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
	publish    func(context.Context, nv.Target) error
	pair       func(context.Context, nv.Target, string) (reg.CleanupFiles, error)
	controller func(context.Context, nv.Target) bool
}

// Reconcile returns the durable record. Only Complete represents a historical
// acceptance. The delivery controller still needs a fresh readiness observation.
func (r Reconciler) Reconcile(ctx context.Context, m Machine) (Record, error) {
	p := r.Publisher
	if r.Gateway == nil || r.Resolve == nil || r.Receipt == nil || r.Recovery == nil || p.Verifier == nil || p.Resolve == nil || p.Namespace != r.Namespace {
		return Record{}, ErrDenied
	}
	op := operation{r, journal{r.API, r.Namespace, r.LedgerUID}, r.Gateway.Execute, p.Publish, r.files, r.signed}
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
		j.InterruptionObserved = rec.InterruptionObserved
		j.Stopped, j.StartClaimed, j.Phase = rec.ObservedAt.UTC(), time.Now().UTC(), Starting
		return op.write(ctx, cm, j, gw.StartVM)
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
	if err != nil || !p.valid(m) || !op.permit(ctx, p.Window, true) {
		return Record{}, ErrDenied
	}
	since := time.Now()
	if op.publish(ctx, m.Original) != nil {
		return Record{}, ErrEvidence
	}
	pair, err := op.pair(ctx, m.Original, "")
	if err != nil || pair.Guest.ObservedAt.Before(since) || !validPair(m.Original, pair, false) {
		return Record{}, ErrEvidence
	}
	if !op.permit(ctx, p.Window, true) {
		return Record{}, ErrDenied
	}
	j := Record{Window: p.canonical(), BeforeAudit: pair.Guest.AuditID, StopClaimed: time.Now().UTC(), Phase: Stopping}
	return op.write(ctx, cm, j, gw.StopVM)
}

func (op operation) write(ctx context.Context, cm *core.ConfigMap, j Record, action gw.Action) (Record, error) {
	if err := op.save(ctx, cm, j); err != nil {
		return Record{}, err
	}
	bounded, cancel := context.WithDeadline(ctx, j.Closes)
	defer cancel()
	if !op.permit(bounded, j.Window, true) {
		return j, ErrDenied
	}
	if action == gw.StopVM {
		pair, err := op.pair(bounded, j.Original, "")
		if err != nil || !validPair(j.Original, pair, false) || pair.Guest.AuditID != j.BeforeAudit {
			return j, ErrEvidence
		}
	}
	// An ambiguous response leaves the durable claim intact. No path issues
	// the operation again, including after a crash between save and Execute.
	out, err := op.execute(bounded, gw.Command{Target: j.target(action)})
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
	if j.NewBootID != "" && t.Subject.BootID != j.NewBootID {
		return j, ErrEvidence
	}
	pair, err := op.pair(ctx, t, j.Original.Subject.BootID)
	if err != nil || j.AfterAudit == "" || !validPair(t, pair, true) || pair.Guest.AuditID != j.AfterAudit {
		since := time.Now()
		if op.publish(ctx, t) != nil {
			return j, ErrEvidence
		}
		pair, err = op.pair(ctx, t, j.Original.Subject.BootID)
		if err != nil || !validPair(t, pair, true) || pair.Guest.ObservedAt.Before(since) || pair.Guest.AuditID == j.BeforeAudit {
			return j, ErrEvidence
		}
		j.NewBootID, j.AfterAudit = t.Subject.BootID, pair.Guest.AuditID
		if err = op.save(ctx, cm, j); err != nil {
			return Record{}, err
		}
		return j, nil
	}
	if !live.ProbePassed || live.ControllerAudit != j.AfterAudit || !op.controller(ctx, t) || !op.permit(ctx, j.Window, false) ||
		!time.Now().Before(pair.Guest.ValidUntil) {
		return j, ErrEvidence
	}
	j.Verified, j.Phase = time.Now().UTC(), Complete
	if err = op.save(ctx, cm, j); err != nil {
		return Record{}, err
	}
	return j, nil
}
