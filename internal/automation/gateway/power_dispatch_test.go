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
	"time"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

type unreadablePowerJournal struct{ client.Client }

func (unreadablePowerJournal) List(context.Context, client.ObjectList, ...client.ListOption) error {
	return ErrDenied
}

const finishFailure = "finish"

func TestPowerDispatchBoundary(t *testing.T) {
	const (
		claimFailure = "claim"
		previous     = "alreadyClaimed"
	)
	for _, tc := range []struct {
		name    string
		action  Action
		refusal int
		want    error
	}{
		{"local", StopVM, 1, ErrPowerNotDispatched},
		{"closed", StartVM, 2, ErrPowerNotDispatched},
		{casePending, StopVM, 1, ErrDenied},
		{previous, StartVM, 2, ErrDenied},
		{caseUnreadable, StopVM, 1, ErrDenied},
		{"resolver", StartVM, 2, ErrDenied},
		{"lostClaim", StopVM, 0, ErrDenied},
		{caseFailedInspection, StartVM, 2, ErrRevocation},
		{"lostFinish", StopVM, 2, ErrRevocation},
		{"issue", StopVM, 0, ErrPowerNotDispatched},
		{"lostActivation", StopVM, 0, ErrUncertain},
		{"activatedStart", StartVM, 3, ErrPowerNotDispatched},
		{"activatedStop", StopVM, 3, ErrPowerNotDispatched},
		{"staleActivation", StopVM, 3, ErrDenied},
		{"unknownActivation", StopVM, 3, ErrDenied},
		{"badInspection", StartVM, 3, ErrRevocation},
		{"execute", StartVM, 0, ErrUncertain},
		{"read", ReadOriginal, 1, ErrDenied},
		{"cancelContext", StartVM, 1, ErrDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := startFixtureWithHook(t, c.Cloud, func(q request) bool { return tc.name != "issue" || q.Method != issue })
			f.auth.Target.Action = tc.action
			f.auth.Target.OperationID = id(123)
			if tc.action == ReadOriginal {
				f.auth.Target.ReadOf = StopVM
			}
			q := Command{Target: f.auth.Target}
			f.badInspect.Store(tc.name == caseFailedInspection || tc.name == "badInspection")
			f.lostActivation.Store(tc.name == "lostActivation")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			cl := f.client(t)
			switch tc.name {
			case "lostClaim":
				cl.journal = &dispatchJournal{Journal: f.store, fail: claimFailure}
			case "lostFinish":
				cl.journal = &dispatchJournal{Journal: f.store, fail: finishFailure}
			case caseUnreadable:
				cl.journal = Store{API: unreadablePowerJournal{f.store.API}, Namespace: f.store.Namespace}
			case previous, casePending:
				ref := Ref{Site: f.auth.Site, ID: id(999)}
				if err := f.store.Begin(ctx, ref, q.Target); err != nil {
					t.Fatal(err)
				}
				if tc.name == previous {
					if f.store.Claim(ctx, ref, q.Target) != nil || f.store.Finish(ctx, ref) != nil {
						t.Fatal("prior claim")
					}
				}
			}
			n := 0
			cl.resolve = func(context.Context, Target) (Authorization, error) {
				n++
				if n == tc.refusal {
					if tc.name == "cancelContext" {
						cancel()
					}
					if tc.name == "staleActivation" {
						changed := f.auth
						changed.Binding.PolicyGeneration++
						return changed, nil
					}
					if tc.name == "resolver" || tc.name == "unknownActivation" {
						return Authorization{}, ErrPowerNotDispatched
					}
					return Authorization{}, ErrDenied
				}
				return f.auth, nil
			}
			out, err := cl.Execute(ctx, q)
			if err != tc.want || out != (Result{}) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if err == ErrPowerNotDispatched {
				refs, err := f.store.Pending(ctx, f.auth.Site)
				if err != nil || len(refs) != 0 || f.active.Load() != 0 {
					t.Fatal("unclosed loan")
				}
			}
		})
	}
}

func TestPowerIssueRequiresClosedLoanAndNoPriorClaim(t *testing.T) {
	const (
		oldClaim   = "olderClaim"
		lostFinish = "issueFinish"
		lostRevoke = "issueRevoke"
	)
	for _, tc := range []struct {
		name string
		want error
	}{
		{"clean", ErrPowerNotDispatched},
		{oldClaim, ErrDenied},
		{casePending, ErrDenied},
		{caseUnreadable, ErrDenied},
		{lostRevoke, ErrRevocation},
		{caseFailedInspection, ErrRevocation},
		{lostFinish, ErrRevocation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := startFixtureWithHook(t, c.ZSvirt, func(q request) bool {
				if q.Method == activate || q.Method == execute {
					t.Errorf("unexpected %s after failed Issue", q.Method)
				}
				return q.Method != issue && (tc.name != lostRevoke || q.Method != revoke)
			})
			f.auth.Target.Action = StartVM
			f.auth.Target.OperationID = id(123)
			target := f.auth.Target
			ctx := t.Context()
			cl := f.client(t)
			switch tc.name {
			case oldClaim, casePending:
				ref := Ref{Site: f.auth.Site, ID: id(999)}
				if f.store.Begin(ctx, ref, target) != nil {
					t.Fatal("previous loan")
				}
				if tc.name == oldClaim && (f.store.Claim(ctx, ref, target) != nil || f.store.Finish(ctx, ref) != nil) {
					t.Fatal("prior claim")
				}
			case caseUnreadable:
				cl.journal = Store{API: unreadablePowerJournal{f.store.API}, Namespace: f.store.Namespace}
			case caseFailedInspection:
				f.badInspect.Store(true)
			case lostFinish:
				cl.journal = &dispatchJournal{Journal: f.store, fail: finishFailure}
			}
			out, err := cl.Execute(ctx, Command{Target: target})
			if err != tc.want || out != (Result{}) || f.active.Load() != 0 {
				t.Fatalf("failed issue: %v, want %v", err, tc.want)
			}
			if tc.want != ErrRevocation && f.calls.Load() != 3 {
				t.Fatalf("expected Issue, Revoke, Inspect; got %d calls", f.calls.Load())
			}
		})
	}
}

func TestPowerPermitDeadlineBeforeClaim(t *testing.T) {
	for _, step := range []int{2, 3} {
		f := startFixture(t, c.Cloud)
		f.auth.Target.Action = StopVM
		f.auth.Target.OperationID = id(123)
		cl := f.client(t)
		n := 0
		cl.resolve = func(context.Context, Target) (Authorization, error) {
			n++
			a := f.auth
			if n == step {
				a.ValidUntil = a.ValidUntil.Add(-time.Minute)
			}
			return a, nil
		}
		q := Command{Target: f.auth.Target}
		if out, err := cl.Execute(t.Context(), q); err != ErrPowerNotDispatched || out != (Result{}) || !cl.PowerUnclaimed(t.Context(), q.Target) || f.active.Load() != 0 {
			t.Fatalf("shortened approval at check %d: %v", step, err)
		}
	}
}

func TestPowerExpiredBeforeClaim(t *testing.T) {
	f := startFixture(t, c.ZSvirt)
	f.auth.Target.Action = StartVM
	f.auth.Target.OperationID = id(123)
	cl := f.client(t)
	original := f.auth
	original.ValidUntil = time.Now().Add(-time.Second)
	for _, e := range []error{nil, ErrDenied, ErrUncertain} {
		cl.resolve = func(context.Context, Target) (Authorization, error) { return f.auth, e }
		want := errPowerBeforeClaim
		if e == ErrUncertain {
			want = ErrDenied
		}
		if err := cl.beforeClaim(t.Context(), original); err != want {
			t.Errorf("expired original with resolver error %v: got %v, want %v", e, err, want)
		}
	}
}

func TestPowerUnclaimedSameOperation(t *testing.T) {
	f := startFixture(t, c.ZSvirt)
	cl := f.client(t)
	ctx := t.Context()
	original := f.auth.Target
	if cl.PowerUnclaimed(ctx, original) {
		t.Fatal("non-power operation")
	}
	original.Action = StopVM
	original.OperationID = id(125)
	if !cl.PowerUnclaimed(ctx, original) {
		t.Fatal("missing empty journal evidence")
	}
	ref := Ref{Site: f.auth.Site, ID: id(333)}
	if f.store.Begin(ctx, ref, original) != nil || f.store.Claim(ctx, ref, original) != nil ||
		f.store.Finish(ctx, ref) != nil {
		t.Fatal("prepare existing operation")
	}
	changed := original
	changed.Action = StartVM
	changed.Create.Binding.VMUUID = id(999)
	if !changed.valid(f.auth.Site.Scope) || cl.PowerUnclaimed(ctx, changed) {
		t.Fatal("old operation disappeared after rebinding")
	}
}

func TestPowerRequiresClaimBeforeDispatch(t *testing.T) {
	for _, action := range []Action{StopVM, StartVM} {
		f := startFixture(t, c.ZSvirt)
		f.auth.Target.Action = action
		f.auth.Target.OperationID = id(145)
		cl := f.client(t)
		sent := 0
		dispatch := func(ctx context.Context, _ Ref, target Target) error {
			if f.active.Load() != 1 || cl.PowerUnclaimed(ctx, target) {
				t.Fatal("missing activation or write fence")
			}
			sent++
			return nil
		}
		ctx := t.Context()
		if cl.With(ctx, f.auth.Target, dispatch) != nil || cl.PowerUnclaimed(ctx, f.auth.Target) {
			t.Fatal("missing durable claim after dispatch")
		}
		if cl.With(ctx, f.auth.Target, dispatch) != ErrDenied || sent != 1 || f.active.Load() != 0 {
			t.Fatal("duplicate dispatch or leaked activation")
		}
	}
}
