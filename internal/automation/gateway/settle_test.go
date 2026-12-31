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

package gateway

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

// A nil embedded backend/Compute panics on any call other than an original job read.
type delayedJob struct {
	c.Compute
	backend
	t      *testing.T
	op     c.Operation
	finish time.Time
	reads  int
}

func (j *delayedJob) GatewayJob(ctx context.Context, op c.Operation, task string) c.Receipt {
	if op != j.op || task != id(7) {
		j.t.Fatal("changed operation or task")
	}
	j.reads++
	if ctx.Err() == nil && !time.Now().Before(j.finish) {
		return c.NewReceipt(c.Completed, task, c.NoFailure)
	}
	return c.NewReceipt(c.Accepted, task, c.NoFailure)
}

type delayedZSvirt struct {
	c.Compute
	job *delayedJob
}

func (z delayedZSvirt) QueryTask(ctx context.Context, op c.Operation, task string) c.Receipt {
	return z.job.GatewayJob(ctx, op, task)
}

func TestZSvirtCreateKeepsFiveSeconds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		op := c.Operation{Action: c.Create, ID: id(6)}
		op.Binding.Scope.Platform = c.ZSvirt
		job := &delayedJob{t: t, op: op, finish: start.Add(6 * time.Second)}
		accepted := c.NewReceipt(c.Accepted, id(7), c.NoFailure)
		got, err := settle(t.Context(), delayedZSvirt{job: job}, op, accepted, func() bool { return true })
		if err != nil || job.reads == 0 || got.TaskID != id(7) || got.Outcome != c.Accepted || time.Since(start) != 5*time.Second {
			t.Fatalf("outcome=%d elapsed=%v error=%v", got.Outcome, time.Since(start), err)
		}
	})
}

func TestCloudSettleBudget(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		action               c.Action
		finish, revoke, wait time.Duration
		want                 c.Outcome
	}{
		{"create past five seconds", c.Create, 6, 0, 6, c.Completed},
		{"create still pending", c.Create, 9, 0, 8, c.Accepted},
		{"create grant withdrawn", c.Create, 7, 6, 6, c.Accepted},
		{"retire", c.Retire, 6, 0, 5, c.Accepted},
		{"power", 0, 6, 0, 5, c.Accepted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				op := c.Operation{Action: tc.action, ID: id(6)}
				op.Binding.Scope.Platform = c.Cloud
				job := &delayedJob{t: t, op: op, finish: start.Add(tc.finish * time.Second)}
				checks := 0
				current := func() bool {
					checks++
					return tc.revoke == 0 || time.Since(start) < tc.revoke*time.Second
				}
				accepted := c.NewReceipt(c.Accepted, id(7), c.NoFailure)
				got, err := settle(t.Context(), job, op, accepted, current)
				if err != nil || got.TaskID != id(7) || got.Outcome != tc.want || time.Since(start) != tc.wait*time.Second {
					t.Fatalf("outcome=%d elapsed=%v error=%v", got.Outcome, time.Since(start), err)
				}
				if tc.revoke != 0 {
					checks--
				}
				if job.reads == 0 || checks != job.reads {
					t.Fatalf("permission checks=%d reads=%d", checks, job.reads)
				}
			})
		})
	}
}

func TestSettleDoesNotReadAfterSlowGrantCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		op := c.Operation{Action: c.Create, ID: id(6)}
		op.Binding.Scope.Platform = c.Cloud
		job := &delayedJob{t: t, op: op}
		accepted := c.NewReceipt(c.Accepted, id(7), c.NoFailure)
		got, err := settle(t.Context(), job, op, accepted, func() bool {
			time.Sleep(9 * time.Second)
			return true
		})
		if err != nil || job.reads != 0 || got.TaskID != id(7) || got.Outcome != c.Accepted {
			t.Fatalf("reads=%d result=%v error=%v", job.reads, got, err)
		}
	})
}
