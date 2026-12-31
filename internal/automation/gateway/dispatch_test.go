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
	"fmt"
	"os"
	"testing"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

const (
	casePending          = "pending"
	caseFailedInspection = "failedInspection"
	caseInstanceFence    = "instanceFence"
	caseUnreadable       = "unreadable"
)

type dispatchJournal struct {
	Journal
	fail             string
	claims, finishes int
}

func (j *dispatchJournal) Begin(ctx context.Context, ref Ref, target Target) error {
	if j.fail == "begin" {
		return ErrDenied
	}
	return j.Journal.Begin(ctx, ref, target)
}

func (j *dispatchJournal) Claim(ctx context.Context, ref Ref, target Target) error {
	j.claims++
	if err := j.Journal.Claim(ctx, ref, target); err != nil {
		return err
	}
	if j.fail == "claim" {
		return fmt.Errorf("lost claim receipt: %w", ErrCreateNotDispatched)
	}
	return nil
}

func (j *dispatchJournal) Finish(ctx context.Context, ref Ref) error {
	j.finishes++
	if j.fail == "finish" {
		return ErrCreateNotDispatched
	}
	return j.Journal.Finish(ctx, ref)
}

func TestCreateDispatchBoundary(t *testing.T) {
	for _, tt := range []struct {
		name                       string
		rotation, claims, finishes int
		want                       error
	}{
		{"begin", 0, 0, 0, ErrDenied},
		{"resolve", 1, 0, 0, ErrDenied},
		{"beforeClaim", 2, 0, 1, ErrCreateNotDispatched},
		{"catalog", 2, 0, 1, ErrDenied},
		{"claim", 0, 1, 1, ErrDenied},
		{"activation", 0, 1, 1, ErrUncertain},
		{"changedAfterActivation", 3, 0, 1, ErrDenied},
		{"execute", 0, 1, 1, ErrUncertain},
		{"inspect", 2, 0, 0, ErrRevocation},
		{"finish", 2, 0, 1, ErrRevocation},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := startFixture(t, c.ZSvirt)
			q := command(f.auth)
			if tt.name == "catalog" {
				f.auth.Target = Target{RequestUID: f.auth.Target.RequestUID, Action: ResolveCatalog}
				q = Command{Target: f.auth.Target}
			}
			cl := f.client(t)
			j := &dispatchJournal{Journal: cl.journal, fail: tt.name}
			cl.journal = j
			calls := 0
			cl.resolve = func(context.Context, Target) (Authorization, error) {
				calls++
				if calls == tt.rotation {
					if calls == 1 {
						return Authorization{}, ErrCreateNotDispatched
					}
					rotated := f.auth
					rotated.Binding.CredentialResourceVersion = "3"
					return rotated, nil
				}
				return f.auth, nil
			}
			f.lostActivation.Store(tt.name == "activation")
			f.badInspect.Store(tt.name == "inspect")
			result, err := cl.Execute(t.Context(), q)
			if err != tt.want || result != (Result{}) || j.claims != tt.claims || j.finishes != tt.finishes ||
				f.active.Load() != 0 {
				t.Fatalf("err=%v claims=%d finishes=%d", err, j.claims, j.finishes)
			}
		})
	}
}

func TestCreateIssueDeniedAndRevoked(t *testing.T) {
	f := startFixture(t, c.Cloud)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	f.startServer(t, dir, func(context.Context, Target) (Permit, error) { return Permit{}, ErrDenied },
		func(context.Context, Permit, Command, func() bool) (Result, error) {
			t.Error("unexpected dispatch")
			return Result{}, ErrDenied
		})
	cl := f.client(t)
	j := &dispatchJournal{Journal: cl.journal}
	cl.journal = j
	if _, err := cl.Execute(t.Context(), command(f.auth)); err != ErrCreateNotDispatched ||
		j.claims != 0 || j.finishes != 1 {
		t.Fatalf("err=%v claims=%d finishes=%d", err, j.claims, j.finishes)
	}
}

func TestCreateRefusedBeforeLoan(t *testing.T) {
	for _, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
		f := startFixture(t, platform)
		cl := f.client(t)
		j := &dispatchJournal{Journal: cl.journal}
		cl.journal = j
		cl.resolve = func(context.Context, Target) (Authorization, error) {
			return Authorization{}, ErrDenied
		}
		q := command(f.auth)
		result, err := cl.Execute(t.Context(), q)
		if err != ErrCreateNotDispatched || result != (Result{}) {
			t.Fatalf("%v local refusal: %v", platform, err)
		}
		if err := cl.With(t.Context(), q.Target, func(context.Context, Ref, Target) error {
			t.Fatal("unexpected dispatch")
			return nil
		}); err != ErrDenied {
			t.Fatal("With must preserve the public refusal")
		}
		rows, err := f.store.Pending(t.Context(), f.auth.Site)
		if err != nil || len(rows) != 0 || j.claims != 0 || j.finishes != 0 || f.calls.Load() != 0 {
			t.Fatalf("unexpected loan or dispatch on %v", platform)
		}
	}
}

// A refusal on the final live lookup leaves no immutable claim and must
// close the activated loan before the original controller can reconcile.
func TestActivatedCreateRefusal(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
	}{
		{"explicit", ErrCreateNotDispatched},
		{"cancelled", ErrDenied},
		{caseUnreadable, ErrDenied},
		{"arbitrary", ErrDenied},
		{casePending, ErrDenied},
		{"operationFence", ErrDenied},
		{caseInstanceFence, ErrDenied},
		{caseFailedInspection, ErrRevocation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := startFixture(t, c.Cloud)
			cl := f.client(t)
			q := command(f.auth)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch tc.name {
			case caseUnreadable:
				cl.journal = Store{API: unreadablePowerJournal{f.store.API}, Namespace: f.store.Namespace}
			case caseFailedInspection:
				f.badInspect.Store(true)
			case casePending:
				if f.store.Begin(ctx, Ref{Site: f.auth.Site, ID: id(950)}, q.Target) != nil {
					t.Fatal("pending loan")
				}
			case "operationFence", caseInstanceFence:
				names := claimNames(f.auth.Site, q.Target)
				name := names[0]
				if tc.name == caseInstanceFence {
					name = names[1]
				}
				cm := tombstone(f.store.Namespace, name, map[string]string{targetKey: "another target"})
				if err := f.store.API.Create(ctx, cm); err != nil {
					t.Fatal(err)
				}
			}
			calls := 0
			cl.resolve = func(context.Context, Target) (Authorization, error) {
				calls++
				if calls != 3 {
					return f.auth, nil
				}
				if f.active.Load() != 1 {
					t.Fatal("not activated")
				}
				if tc.name == "cancelled" {
					cancel()
				}
				if tc.name == "arbitrary" {
					return Authorization{}, ErrCreateNotDispatched
				}
				return Authorization{}, ErrDenied
			}
			got, err := cl.Execute(ctx, q)
			if calls != 3 || err != tc.want || got != (Result{}) || f.active.Load() != 0 {
				t.Fatalf("calls=%d err=%v", calls, err)
			}
			if tc.name == "explicit" {
				sent := 0
				send := func(context.Context, Ref, Target) error { sent++; return nil }
				if cl.With(ctx, q.Target, send) != nil || cl.With(ctx, q.Target, send) != ErrDenied || sent != 1 {
					t.Fatal("wrong dispatch count")
				}
			}
		})
	}
}
