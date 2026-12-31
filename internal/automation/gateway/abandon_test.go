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
	"bytes"
	"context"
	"encoding/json"
	"os"
	"slices"
	"testing"
	"time"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

const invalidAttempt = "attempted"
const attemptDispatched = "dispatched"

func TestAbandonRequiresUnconsumedActivation(t *testing.T) {
	for _, scenario := range []string{
		"unused", "expired-loan", "restarted", "malformed", invalidAttempt, attemptDispatched, "missing", "audit-failure",
	} {
		t.Run(scenario, func(t *testing.T) { checkAbandon(t, scenario) })
	}
}

func checkAbandon(t *testing.T, scenario string) {
	t.Helper()
	f := startFixture(t, c.ZSvirt)
	cmd := command(f.auth)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	source := func(context.Context, Target) (Permit, error) { return permit(f.auth, cmd), nil }
	calls := 0
	forward := func(context.Context, Permit, Command, func() bool) (Result, error) {
		calls++
		return Result{}, ErrDenied
	}
	srv := f.startServer(t, dir, source, forward)
	ref := Ref{Site: f.auth.Site, ID: id(31)}
	q := request{Version: protocol, Nonce: id(30), Ref: ref,
		Proposal: &proposal{Authorization: f.auth, Until: time.Now().Add(20 * time.Second)}}
	send := func(method string, want bool) {
		t.Helper()
		q.Method = method
		if _, ok := srv.handle(t.Context(), q); ok != want {
			t.Fatalf("%s: want %t, got %t", method, want, ok)
		}
	}
	send(issue, true)
	send(activate, true)
	q.Proposal = nil
	switch scenario {
	case "expired-loan":
		l := srv.loans[ref]
		l.grant.Until = time.Now().Add(-time.Second)
		srv.loans[ref] = l
	case "restarted":
		srv.Close()
		srv = f.startServer(t, dir, source, forward)
	case "malformed":
		send(execute, false)
	case invalidAttempt, attemptDispatched:
		if scenario == invalidAttempt {
			cmd.Bootstrap = []byte("changed payload")
		}
		q.Command = &cmd
		send(execute, false)
		q.Command = nil
	case "missing":
		if err := srv.root.Remove(ref.ID); err != nil {
			t.Fatal(err)
		}
		send(revoke, false)
	case "audit-failure":
		if err := srv.root.Rename(eventLog, eventLog+".prior"); err != nil {
			t.Fatal(err)
		}
		if err := srv.root.Mkdir(eventLog, 0700); err != nil {
			t.Fatal(err)
		}
		send(revoke, false)
		if err := srv.root.Remove(eventLog); err != nil {
			t.Fatal(err)
		}
		if err := srv.root.Rename(eventLog+".prior", eventLog); err != nil {
			t.Fatal(err)
		}
	}
	send(revoke, true)
	send(inspect, true)
	methods := auditMethods(t, srv, ref)
	if scenario == "unused" {
		if !slices.Equal(methods, []string{issue, activate, abandon, revoke, inspect}) {
			t.Fatal(methods)
		}
		send(revoke, true)
		send(inspect, true)
		send(abandon, false)
		if !slices.Equal(auditMethods(t, srv, ref), append(methods, revoke, inspect, "!Invalid")) {
			t.Fatal("repeated or injected abandon")
		}
	} else if slices.Contains(methods, abandon) {
		t.Fatal(methods)
	}
	if (calls == 1) != (scenario == attemptDispatched) || calls > 1 {
		t.Fatal("unexpected dispatch count", calls)
	}
}

func auditMethods(t *testing.T, srv *Server, ref Ref) []string {
	t.Helper()
	data, err := srv.root.ReadFile(eventLog)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, 0, bytes.Count(data, []byte{10}))
	for row := range bytes.SplitSeq(bytes.TrimSpace(data), []byte{'\n'}) {
		var event struct {
			Method, RefSHA256 string
			Allowed           bool
		}
		if json.Unmarshal(row, &event) != nil || event.RefSHA256 != key(ref) {
			t.Fatal("invalid record")
		}
		if !event.Allowed {
			event.Method = "!" + event.Method
		}
		out = append(out, event.Method)
	}
	return out
}
