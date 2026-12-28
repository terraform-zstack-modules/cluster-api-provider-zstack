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

// Command cutover runs one isolated, operator-owned TCP listener. Only the
// process owner can send commands via the original stdin pipe.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"slices"
	"time"

	strict "sigs.k8s.io/json"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	lb "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/loadbalancer"
)

const (
	attach  = "attach"
	replace = "switch"
	detach  = "detach"
)

type experiment struct {
	pool                            *identity.Pool
	request                         identity.Request
	listener                        *lb.Listener
	router                          *router
	attaching, switching, detaching cloud.Grant
	health                          func(context.Context, cloud.Target, string) c.Reason
	clientID                        string
	next                            string
}

func prepare(cfg *config) *experiment {
	g := cfg.Grant
	old, next := g.Plan.Old, g.Plan.New
	if old == (cloud.Member{}) || next == (cloud.Member{}) || old == next || !g.DelegateMembers ||
		cfg.AttachID == "" || cfg.DetachID == "" || g.Plan.ID == "" ||
		cfg.AttachID == g.Plan.ID || cfg.DetachID == g.Plan.ID {
		return nil
	}
	a, d := g, g
	a.GrantID, a.Plan = cfg.AttachID, cloud.Plan{ID: cfg.AttachID, New: old}
	d.GrantID, d.Plan = cfg.DetachID, cloud.Plan{ID: cfg.DetachID, Old: next}
	l, reason := lb.NewListener(cloud.Snapshot{Target: g.Target, Members: []cloud.Member{},
		Exclusive: true, DelegateMembers: true, PassThrough: true}, a, g, d)
	v := cfg.verifier()
	if reason != c.NoFailure || v == nil {
		return nil
	}
	pool, request, err := cfg.session()
	if err != nil {
		return nil
	}
	return &experiment{pool: pool, request: request, listener: l, attaching: a, switching: g, detaching: d,
		health: v.check, clientID: v.clientID, next: attach}
}

type event struct {
	At                              time.Time
	Phase                           string
	Result                          c.Reason
	Platform                        c.Platform
	Target, Owner, Client, Revision string
	Members                         []string
	Retained                        bool
	Timeline                        *timeline `json:",omitempty"`
}

func (run *experiment) report(ctx context.Context, phase string, reason c.Reason, log *timeline) event {
	s := run.listener.Inventory()
	ids := make([]string, len(s.Members))
	for i, m := range s.Members {
		ids[i] = fingerprint(m)
	}
	return event{At: time.Now().UTC(), Phase: phase, Result: reason, Platform: s.Target.Key.Scope.Platform,
		Target: fingerprint(s.Target), Owner: fingerprint(s.Target.Owner), Client: run.clientID, Revision: s.Revision,
		Members: ids, Retained: run.router.retained(ctx), Timeline: log}
}

func emit(v any) bool { return json.NewEncoder(os.Stdout).Encode(v) == nil }

func (run *experiment) reconcile(ctx context.Context, g cloud.Grant) c.Reason {
	for range 5 {
		before := run.listener.Inventory()
		done, r := run.advance(ctx, g, false)
		run.router.prune()
		after := run.listener.Inventory()
		if after.Revision != before.Revision && !emit(run.report(ctx, "membership", r, nil)) {
			return c.InvalidResponse
		}
		if r == c.Conflict || r == c.Timeout {
			continue
		}
		if r != c.NoFailure || done {
			return r
		}
	}
	return c.Conflict
}

func (run *experiment) cutover(ctx context.Context) (*timeline, c.Reason) {
	log := new(timeline)
	first := run.sample(ctx)
	log.append(first)
	if first.Result != c.NoFailure {
		return log, first.Result
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go run.monitor(ctx, log, stop, done)
	r := run.reconcile(ctx, run.switching)
	close(stop)
	<-done
	last := run.sample(ctx)
	log.append(last)
	if r != c.NoFailure {
		return log, r
	}
	return log, last.Result
}

func (run *experiment) command(ctx context.Context, cmd string) event {
	if cmd != run.next || cmd == "" {
		return run.report(ctx, "rejected", c.InvalidRequest, nil)
	}
	var r c.Reason
	var log *timeline
	var expected []cloud.Member
	var id, next string
	p := run.switching.Plan
	switch cmd {
	case attach:
		r = run.reconcile(ctx, run.attaching)
		id, next, expected = run.attaching.GrantID, replace, []cloud.Member{p.Old}
	case replace:
		log, r = run.cutover(ctx)
		id, next, expected = run.switching.GrantID, detach, []cloud.Member{p.New}
	case detach:
		r = run.reconcile(ctx, run.detaching)
		id = run.detaching.GrantID
	default:
		return run.report(ctx, "rejected", c.InvalidRequest, nil)
	}
	e := run.report(ctx, cmd, r, log)
	if r == c.NoFailure {
		if !e.Retained || !slices.Equal(run.listener.Inventory().Members, expected) {
			e.Result = c.Conflict
		} else {
			run.listener.Revoke(id)
			run.next = next
		}
	}
	return e
}

func (run *experiment) serve(ctx context.Context, input *bufio.Scanner) bool {
	if _, r := run.advance(ctx, run.attaching, true); r != c.NoFailure {
		_ = emit(event{Phase: "preflight", Result: r})
		return false
	}
	run.router = bind(ctx, run.switching, run.listener)
	if run.router == nil {
		return false
	}
	defer func() { _ = run.router.frontend.Close() }()
	go run.router.serve(ctx)
	if !emit(run.report(ctx, "listening", c.NoFailure, nil)) {
		return false
	}
	for input.Scan() {
		cmd := input.Text()
		if cmd == "quit" {
			return run.next == ""
		}
		if cmd == "inspect" {
			if !emit(run.report(ctx, cmd, c.NoFailure, nil)) {
				return false
			}
			continue
		}
		if !emit(run.command(ctx, cmd)) {
			return false
		}
	}
	return false
}

func start() bool {
	input := bufio.NewScanner(os.Stdin)
	input.Buffer(make([]byte, 4096), 1<<20)
	if !input.Scan() {
		return false
	}
	var cfg config
	problems, err := strict.UnmarshalStrict(input.Bytes(), &cfg)
	clear(input.Bytes())
	defer clear(cfg.Credentials)
	if err != nil || len(problems) > 0 {
		return false
	}
	run := prepare(&cfg)
	if run == nil {
		return false
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	success := run.serve(ctx, input)
	logout, stop := context.WithTimeout(context.Background(), 30*time.Second)
	defer stop()
	return run.pool.Close(logout) == nil && success
}

func main() {
	if !start() {
		_ = emit(event{Phase: "incomplete", Result: c.InvalidResponse})
		os.Exit(1)
	}
}
