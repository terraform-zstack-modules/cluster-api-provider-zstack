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

func TestCoordinationDrains(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		s := Site{AccountUUID: "first"}
		g := NewCoordination(s)
		loan, release, ok := g.enter(ctx, s, CreateVM)
		if !ok {
			t.Fatal("first loan denied")
		}
		var stale context.Context
		stop := make(chan struct{})
		result := make(chan error, 1)
		go func() {
			_, err := Exclusive(ctx, g, func(owned context.Context) (bool, error) {
				stale = context.WithoutCancel(owned)
				<-stop
				return true, nil
			})
			result <- err
		}()
		synctest.Wait()
		if stale != nil {
			t.Fatal("entered before cleanup")
		}
		if _, _, ok := g.enter(loan, s, CreateVM); ok {
			t.Fatal("draining loan granted nested access")
		}
		release()
		synctest.Wait()
		if stale == nil {
			t.Fatal("exclusive did not start")
		}
		resumed := make(chan bool, 1)
		go func() {
			_, leave, ok := g.enter(ctx, s, CreateVM)
			if ok {
				leave()
			}
			resumed <- ok
		}()
		synctest.Wait()
		select {
		case <-resumed:
			t.Fatal("ordinary call failed or bypassed gate")
		default:
		}
		close(stop)
		if err := <-result; err != nil || !<-resumed {
			t.Fatal("ordinary call did not resume", err)
		}
		if _, _, ok := g.enter(stale, s, CreateVM); ok {
			t.Fatal("escaped context admitted")
		}
	})
}

func TestCoordinationCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := NewCoordination(Site{})
		ctx := t.Context()
		loan, leave, _ := g.enter(ctx, Site{}, CreateVM)
		blocked := func(context.Context) (bool, error) {
			t.Fatal("unexpected access")
			return true, nil
		}
		start := time.Now()
		if _, err := Exclusive(loan, g, blocked); err != ErrDenied || !time.Now().Equal(start) {
			t.Fatal("ordinary loan waited on itself")
		}
		short, cancel := context.WithTimeout(ctx, time.Millisecond)
		defer cancel()
		if _, err := Exclusive(short, g, blocked); err != context.DeadlineExceeded {
			t.Fatal("cancelled writer", err)
		}
		if _, err := Exclusive(ctx, g, blocked); err != ErrDenied || time.Since(start) > 9*time.Second {
			t.Fatal("unbounded drain", err)
		}
		leave()
		_, err := Exclusive(ctx, g, func(owned context.Context) (bool, error) {
			if _, err := Exclusive(ctx, g, blocked); err != ErrDenied {
				t.Fatal("another writer admitted")
			}
			short, cancel := context.WithTimeout(ctx, time.Millisecond)
			defer cancel()
			if _, _, ok := g.enter(short, Site{}, CreateVM); ok || short.Err() == nil {
				t.Fatal("reader cancellation ignored")
			}
			if _, _, ok := g.enter(ctx, Site{}, CreateVM); ok {
				t.Fatal("reader bypassed exclusive phase")
			}
			return false, context.Canceled
		})
		if err != context.Canceled {
			t.Fatal(err)
		}
		if _, release, ok := g.enter(ctx, Site{}, CreateVM); !ok {
			t.Fatal("failed owner did not release")
		} else {
			release()
		}
	})
}

func TestCoordinationClients(t *testing.T) {
	f := startFixture(t, c.Cloud)
	g := NewCoordination(f.auth.Site)
	f.service.Coordination = g
	first, second := f.client(t), f.client(t)
	other := startFixture(t, c.ZSvirt)
	other.service.Coordination = NewCoordination(other.auth.Site)
	foreign := other.client(t)
	send := func(context.Context, Ref, Target) error { return nil }
	ctx := t.Context()
	done, err := Exclusive(ctx, g, func(owned context.Context) (bool, error) {
		if _, _, ok := g.enter(owned, other.auth.Site, CreateVM); ok {
			t.Fatal("wrong site")
		}
		if err := foreign.With(owned, other.auth.Target, send); err != nil {
			t.Fatal("independent site blocked", err)
		}
		short, cancel := context.WithTimeout(ctx, 10*time.Millisecond)
		defer cancel()
		if err := first.With(short, f.auth.Target, send); err != ErrDenied || short.Err() == nil {
			t.Fatal("other client bypassed gate")
		}
		return Exclusive(owned, g, func(nested context.Context) (bool, error) {
			return true, second.With(nested, f.auth.Target, send)
		})
	})
	if err != nil || !done || f.active.Load() != 0 || other.active.Load() != 0 {
		t.Fatal("owner authorization or cleanup", err)
	}
}

func TestNestedCatalogDuringDrain(t *testing.T) {
	for _, stage := range []int{1, 2, 3} {
		t.Run([]string{"resolve", "issued", "activated"}[stage-1], func(t *testing.T) {
			f := startFixture(t, c.Cloud)
			r := startFixture(t, c.Cloud)
			r.auth.Target = Target{RequestUID: f.auth.Target.RequestUID, Action: ResolveCatalog}
			g := NewCoordination(f.auth.Site)
			f.service.Coordination = g
			r.service.Coordination = g
			cl, query := f.client(t), r.client(t)
			first := cl.resolve
			ctx, stop := context.WithTimeout(t.Context(), 4*time.Second)
			defer stop()
			counts, sent := 0, 0
			done := make(chan error, 1)
			cl.resolve = func(call context.Context, target Target) (Authorization, error) {
				counts++
				if counts == stage {
					go func() {
						_, err := Exclusive(ctx, g, func(context.Context) (bool, error) {
							if f.active.Load() != 0 || r.active.Load() != 0 {
								return false, ErrRevocation
							}
							return true, nil
						})
						done <- err
					}()
					for {
						g.mu.Lock()
						queued := g.owner != nil
						g.mu.Unlock()
						if queued {
							break
						}
						if ctx.Err() != nil {
							t.Fatal(ctx.Err())
						}
						time.Sleep(time.Millisecond)
					}
				}
				if counts >= stage && query.With(call, r.auth.Target, func(context.Context, Ref, Target) error { return nil }) != nil {
					return Authorization{}, ErrDenied
				}
				return first(call, target)
			}
			err := cl.with(ctx, f.auth.Target, func(context.Context, Ref, Target) error { sent++; return nil })
			if e := <-done; e != nil {
				t.Fatal(e)
			}
			if err != nil || sent != 1 {
				t.Fatalf("call=%d sent=%d err=%v", counts, sent, err)
			}
		})
	}
}

func TestNestedCatalogBoundaries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		site := Site{AccountUUID: "original"}
		g := NewCoordination(site)
		call, leave, ok := g.enter(ctx, site, CreateVM)
		if !ok {
			t.Fatal("original rejected")
		}
		done := make(chan error, 1)
		go func() {
			_, err := Exclusive(ctx, g, func(owned context.Context) (bool, error) {
				if _, _, ok := g.enter(call, site, ResolveCatalog); ok {
					t.Error("expired parent during exclusive")
				}
				return true, nil
			})
			done <- err
		}()
		synctest.Wait()
		for _, act := range []Action{CreateVM, StartVM, ReadOriginal, RetireVM, RemoveTag, StopVM} {
			if _, _, ok := g.enter(call, site, act); ok {
				t.Fatal("admitted unrelated action", act)
			}
		}
		if _, _, ok := g.enter(call, Site{}, ResolveCatalog); ok {
			t.Fatal("wrong site")
		}
		sub, complete, ok := g.enter(call, site, ResolveCatalog)
		if !ok {
			t.Fatal("catalog blocked")
		}
		if _, _, ok := g.enter(sub, site, ResolveCatalog); ok {
			t.Fatal("recursive catalog admitted")
		}
		leave()
		if _, _, ok := g.enter(call, site, ResolveCatalog); ok {
			t.Fatal("expired parent while draining")
		}
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("owner entered before catalog exit")
		default:
		}
		complete()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if _, _, ok := g.enter(call, site, ResolveCatalog); ok {
			t.Fatal("stale context revived")
		}
	})
}
