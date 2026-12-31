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
	"os"
	"sync/atomic"
	"testing"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

func retirementCommand(f *fixture) Command {
	t := &f.auth.Target
	t.Action = RetireVM
	t.OperationID = vm.RetireOperation(t.Create).ID
	t.RootUUID = id(81)
	return Command{Target: *t}
}

func TestRetirementClaimAfterActivation(t *testing.T) {
	for _, tt := range []struct {
		name                         string
		lost, denied                 bool
		decision                     c.Decision
		wantCAS, wantClaim, wantSend int
	}{
		{"live retirement", false, false, c.Allowed, 1, 1, 1},
		{"unacknowledged activation", true, false, c.Allowed, 0, 1, 0},
		{"approval withdrawn after activation", false, true, c.Allowed, 0, 0, 0},
		{"controller declined", false, false, c.Denied, 1, 0, 0},
		{"controller uncertain", false, false, c.Unverified, 1, 0, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := startFixture(t, c.Cloud)
			q := retirementCommand(f)
			cl := f.client(t)
			f.lostActivation.Store(tt.lost)
			journal := &dispatchJournal{Journal: f.store}
			cl.journal = journal
			cas, send := 0, 0
			cl.resolve = func(context.Context, Target) (Authorization, error) {
				if tt.denied && f.active.Load() > 0 {
					return Authorization{}, ErrDenied
				}
				return f.auth, nil
			}
			cl.retire = func(_ context.Context, op c.Operation) c.Decision {
				if f.active.Load() != 1 || journal.claims != 0 || op != vm.RetireOperation(q.Target.Create) {
					t.Fatal("controller claim out of order")
				}
				cas++
				return tt.decision
			}
			err := cl.With(t.Context(), q.Target, func(context.Context, Ref, Target) error {
				if cas != 1 || journal.claims != 1 {
					t.Fatal("no durable retirement fences")
				}
				send++
				return ErrUncertain
			})
			if err == nil || cas != tt.wantCAS || journal.claims != tt.wantClaim || send != tt.wantSend || journal.finishes != 1 || f.active.Load() != 0 {
				t.Fatalf("CAS %d, claim %d, dispatch %d, exit %v", cas, journal.claims, send, err)
			}
		})
	}
}

func TestNestedRetirementInspection(t *testing.T) {
	for _, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
		t.Run(string(platform), func(t *testing.T) {
			f := startFixture(t, platform)
			q := retirementCommand(f)
			inspect := q
			inspect.Target.Action, inspect.Target.ReadOf = ReadOriginal, RetireVM
			f.service.Coordination = NewCoordination(f.auth.Site)
			source := func(_ context.Context, t Target) (Permit, error) {
				if t != q.Target && t != inspect.Target {
					return Permit{}, ErrDenied
				}
				a := f.auth
				a.Target = t
				return permit(a, Command{Target: t}), nil
			}
			var reads, writes atomic.Int32
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			f.startServer(t, dir, source, func(_ context.Context, p Permit, cmd Command, current func() bool) (Result, error) {
				if !current() {
					return Result{}, ErrDenied
				}
				if cmd.Target == inspect.Target {
					reads.Add(1)
					return Result{Outcome: c.Completed, Recycle: &c.RecycleTarget{Binding: q.Target.Create.Binding, RootVolumeUUID: q.Target.RootUUID, ImageID: p.ImageID, State: c.Present}}, nil
				}
				if cmd.Target != q.Target || reads.Load() != 1 {
					return Result{}, ErrDenied
				}
				writes.Add(1)
				return Result{Outcome: c.Completed}, nil
			})
			cl := f.client(t)
			cl.resolve = func(ctx context.Context, t Target) (Authorization, error) {
				p, e := source(ctx, t)
				return p.Authorization, e
			}
			cl.retire = func(ctx context.Context, op c.Operation) c.Decision {
				rows, err := f.store.Pending(ctx, f.auth.Site)
				if err != nil || len(rows) != 1 || op != vm.RetireOperation(q.Target.Create) {
					return c.Denied
				}
				out, e := cl.Execute(ctx, inspect)
				if e != nil || out.Recycle == nil || out.Recycle.RootVolumeUUID != q.Target.RootUUID {
					return c.Denied
				}
				return c.Allowed
			}
			result, err := Exclusive(t.Context(), f.service.Coordination, func(ctx context.Context) (Result, error) { return cl.Execute(ctx, q) })
			rows, e := f.store.Pending(t.Context(), f.auth.Site)
			if err != nil || result.Outcome != c.Completed || reads.Load() != 1 || writes.Load() != 1 || len(rows) != 0 || e != nil {
				t.Fatalf("exclusive inspection failed: reads=%d writes=%d pending=%d err=%v", reads.Load(), writes.Load(), len(rows), err)
			}
		})
	}
}
