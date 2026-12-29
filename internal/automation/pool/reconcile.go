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

// Package pool reconciles a single managed worker pool without taking over
// Machine deletion or bypassing the scale subresource.
package pool

import (
	"context"
	"errors"
	"math"

	core "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	d "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
)

var (
	ErrJournal  = errors.New("ResizeJournalUnavailable")
	ErrEvidence = errors.New("PoolEvidencePending")
	ErrUnknown  = errors.New("ResizeOutcomeUnknown")
	ErrConflict = errors.New("ResizeConflict")
	ErrDenied   = errors.New("ManagedResizeDenied")
)

type Result struct {
	Generation                       int64
	Pool                             d.PoolStatus
	Settled, Degraded, ProbeRequired bool
}

type run struct {
	ledger
	actor         client.Client
	owner         Subject
	grant         d.ResizeGrant
	generation    int64
	want, initial int32
	inspect       Inspect
	check         func(context.Context) bool
	confirm       func(context.Context) error
}

const converged = "Converged"

func (r run) result(s d.PoolStatus) Result {
	return Result{Generation: r.generation, Pool: s, Degraded: s.Workers.Desired == 1, ProbeRequired: true}
}

func (r run) reconcile(ctx context.Context) (Result, error) {
	cm, prior, err := r.load(ctx)
	if err != nil {
		return Result{}, err
	}
	s, err := d.ReadPool(ctx, r.actor, r.grant)
	if prior.Generation != 0 && !prior.Done {
		if err != nil {
			return Result{}, ErrUnknown
		}
		return r.recover(ctx, cm, prior, s)
	}
	if err != nil {
		return Result{}, classify(err)
	}
	expected := r.initial
	if prior.Done {
		expected = prior.To
	}
	if s.Workers.Desired != int64(expected) {
		return r.result(s), ErrConflict
	}
	if s.Phase != converged {
		return r.result(s), nil
	}
	if s.Workers.Desired < 1 || s.Workers.Desired > math.MaxInt32 {
		return Result{}, ErrEvidence
	}
	next := record{Owner: r.owner, Generation: r.generation, From: int32(s.Workers.Desired), To: r.want, Version: s.ResourceVersion, DeferredRelease: prior.DeferredRelease}
	if next.From == r.want {
		if prior.Generation == r.generation {
			out := r.result(s)
			if _, err = r.inventory(ctx, s.ResourceVersion, r.want, nil); err != nil {
				return out, err
			}
			out.Settled = true
			return out, nil
		}
		return r.settle(ctx, cm, next, s)
	}
	if next.From > r.want {
		next.Original, err = r.inventory(ctx, next.Version, next.From, nil)
		if err != nil {
			return r.result(s), err
		}
	}
	if !r.check(ctx) {
		return Result{}, ErrDenied
	}
	if err = r.save(ctx, cm, next); err != nil {
		return Result{}, err
	}
	if !r.check(ctx) {
		return Result{}, r.abort(ctx, cm, prior, ErrDenied)
	}
	updated, err := d.ResizePool(ctx, r.actor, r.grant, d.ResizeRequest{PoolUID: r.owner.PoolUID, ResourceVersion: next.Version, Replicas: r.want})
	if err != nil {
		var field *d.FieldError
		if errors.As(err, &field) || err.Error() == "ResizePending" || err.Error() == "UnsafeDrainPolicy" {
			return Result{}, r.abort(ctx, cm, prior, classify(err))
		}
		return Result{}, ErrUnknown
	}
	// Acknowledgement alone doesn't release quota. Re-observe on the next pass.
	return r.result(updated), nil
}

func classify(err error) error {
	var field *d.FieldError
	if errors.As(err, &field) && field.Reason == "ResizeConflict" {
		return ErrConflict
	}
	return err
}

func (r run) abort(ctx context.Context, cm *core.ConfigMap, prior record, cause error) error {
	if err := r.save(ctx, cm, prior); err != nil {
		return err
	}
	return cause
}

func (r run) recover(ctx context.Context, cm *core.ConfigMap, j record, first d.PoolStatus) (Result, error) {
	second, err := d.ReadPool(ctx, r.actor, r.grant)
	if err != nil || first.ResourceVersion == j.Version || first.ResourceVersion != second.ResourceVersion ||
		first.Workers.Desired != int64(j.To) || second.Workers.Desired != first.Workers.Desired || !r.check(ctx) {
		return Result{}, ErrUnknown
	}
	if first.Phase != converged || second.Phase != converged {
		return r.result(second), nil
	}
	return r.settle(ctx, cm, j, second)
}

func (r run) settle(ctx context.Context, cm *core.ConfigMap, j record, s d.PoolStatus) (Result, error) {
	if _, err := r.inventory(ctx, s.ResourceVersion, j.To, j.Original); err != nil {
		return r.result(s), err
	}
	if !r.check(ctx) {
		return Result{}, ErrDenied
	}
	// A 3 -> 1 shrink may be superseded by 2 before retirement finishes.
	// Persist the proven reclamation and release only at the live target.
	j.DeferredRelease = j.DeferredRelease || j.From > j.To
	if j.DeferredRelease && j.To == r.want {
		if err := r.confirm(ctx); err != nil {
			return r.result(s), err
		}
		j.DeferredRelease = false
	}
	j.Original, j.Done = nil, true
	if err := r.save(ctx, cm, j); err != nil {
		return r.result(s), err
	}
	if j.Generation != r.generation {
		return r.result(s), ErrConflict
	}
	out := r.result(s)
	out.Settled = true
	return out, nil
}
