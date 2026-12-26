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

package identity

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

type fakeSession struct {
	contracts.Compute
	caps            contracts.Capabilities
	reason          contracts.Reason
	onVerify        func()
	blockRevocation bool
	revocations     int
}

func (s *fakeSession) Capabilities(context.Context, contracts.Scope, string) (contracts.Capabilities, contracts.Reason) {
	if s.onVerify != nil {
		s.onVerify()
	}
	return s.caps, s.reason
}

func (s *fakeSession) Revoke(context.Context) error {
	s.revocations++
	if s.blockRevocation {
		return errors.New(marker)
	}
	return nil
}

type harness struct {
	*testSource
	pool       *Pool
	logins     []*fakeSession
	dispatched []contracts.Compute
}

func setup(t *testing.T, platform contracts.Platform) *harness {
	t.Helper()
	h := &harness{testSource: source(t, platform)}
	p, err := NewPool(h.reader, h.authorize, func(_ context.Context, _ Registration, _ *http.Client, cred Credentials) (Session, error) {
		if string(cred.Bytes()) != marker {
			return nil, ErrCredentialExpired
		}
		session := &fakeSession{caps: h.caps}
		h.logins = append(h.logins, session)
		return session, nil
	}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	h.pool = p
	return h
}

func (h *harness) run(ctx context.Context) error {
	return h.pool.WithSession(ctx, h.req, func(_ context.Context, client contracts.Compute) {
		h.dispatched = append(h.dispatched, client)
	})
}

func TestSessionIsolation(t *testing.T) {
	for _, platform := range []contracts.Platform{contracts.Cloud, contracts.ZSvirt} {
		t.Run(string(platform), func(t *testing.T) {
			h := setup(t, platform)
			run := func() {
				t.Helper()
				if err := h.run(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			run()
			run()
			if len(h.logins) != 1 || h.dispatched[0] != h.dispatched[1] {
				t.Fatal("same session not reused")
			}
			h.reg.Tenant = "tenant-other"
			run()
			h.reg.Scope.Project = "project-other"
			h.req.Project = h.reg.Scope.Project
			h.req.Bound = nil
			h.caps.Scope = h.reg.Scope
			run()
			if len(h.logins) != 3 || h.dispatched[1] == h.dispatched[2] || h.dispatched[2] == h.dispatched[3] {
				t.Fatal("session reused across tenants or projects")
			}
			h.reg.Credential.Namespace = "other-space"
			h.reg.CA.Namespace = h.reg.Credential.Namespace
			h.reg.Scope.Namespace = h.reg.Credential.Namespace
			h.req.ConnectionSecret = h.reg.Credential
			h.req.Namespace = h.reg.Scope.Namespace
			h.caps.Scope = h.reg.Scope
			if err := h.run(t.Context()); err != ErrSecretUnavailable || len(h.logins) != 3 {
				t.Fatal("read same-name foreign Secret")
			}
		})
	}
}

func TestSessionRotation(t *testing.T) {
	h := setup(t, contracts.Cloud)
	for index, rotate := range []func(){
		func() {},
		func() { h.reader.objects[h.reg.Credential].ResourceVersion = "opaque-a" },
		func() { h.reader.objects[h.reg.Credential].UID = "replaced" },
		func() { h.reader.objects[h.reg.CA].ResourceVersion = "opaque-b" },
		func() { h.reader.objects[h.reg.CA].UID = "reissued" },
	} {
		rotate()
		if err := h.run(t.Context()); err != nil {
			t.Fatal(err)
		}
		if len(h.logins) != index+1 || (index > 0 && h.logins[index-1].revocations != 1) {
			t.Fatal("old session was not revoked before replacement")
		}
	}
}

func TestFailedRotation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*harness)
		want   error
	}{
		{"wrong project", func(h *harness) { h.caps.Scope.Project = "unrelated" }, ErrProjectMismatch},
		{"denied grant", func(h *harness) { h.caps.Permissions[contracts.VMCreate] = contracts.Denied }, ErrPermissionDenied},
		{"unknown grant", func(h *harness) { delete(h.caps.Permissions, contracts.ScopeRead) }, ErrPermissionUnknown},
		{"unknown network", func(h *harness) { h.caps.Network = contracts.Unverified }, ErrNetworkUnknown},
		{"network denied", func(h *harness) { h.caps.Network = contracts.Denied }, ErrNetworkUnsupported},
		{"no bootstrap", func(h *harness) { h.caps.BootstrapDelivery = contracts.Denied }, ErrBootstrapBlocked},
		{"expired", func(h *harness) { h.reader.objects[h.reg.Credential].Data[credentialKey] = []byte("expired") }, ErrCredentialExpired},
		{"bad CA", func(h *harness) { h.reader.objects[h.reg.CA].Data[bundleKey] = []byte("invalid") }, ErrTLSUntrusted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := setup(t, contracts.Cloud)
			if err := h.run(t.Context()); err != nil {
				t.Fatal(err)
			}
			h.reader.objects[h.reg.Credential].ResourceVersion = "rotated"
			tc.change(h)
			if err := h.run(t.Context()); err != tc.want {
				t.Fatal(err)
			}
			if h.logins[0].revocations != 1 || len(h.dispatched) != 1 {
				t.Fatal("failed rotation reused old session")
			}
			if len(h.logins) > 1 && h.logins[1].revocations != 1 {
				t.Fatal("unverified session left active")
			}
		})
	}
}

func TestPendingRevocation(t *testing.T) {
	h := setup(t, contracts.Cloud)
	if err := h.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	old := h.logins[0]
	old.blockRevocation = true
	h.reader.objects[h.reg.Credential].ResourceVersion = "rev-2"
	for range 2 {
		if err := h.run(t.Context()); err != ErrRevocationPending {
			t.Fatal(err)
		}
		if len(h.logins) != 1 || len(h.dispatched) != 1 {
			t.Fatal("pending revocation bypassed")
		}
	}
	old.blockRevocation = false
	if err := h.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if old.revocations != 3 || len(h.logins) != 2 || h.dispatched[1] == old {
		t.Fatal("did not recover after confirmed logout")
	}
}

// Rotate between permission verification and dispatch. A concurrent waiter must
// read the latest Secret after serialization, never install the prior snapshot.
func TestConcurrentRotation(t *testing.T) {
	h := setup(t, contracts.ZSvirt)
	if err := h.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	entered, resume := make(chan struct{}), make(chan struct{})
	old := h.logins[0]
	old.onVerify = func() { close(entered); <-resume }
	first, second := make(chan error, 1), make(chan error, 1)
	go func() { first <- h.run(t.Context()) }()
	select {
	case <-entered:
	case err := <-first:
		t.Fatalf("exited before verification: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("session verification timed out")
	}
	go func() { second <- h.run(t.Context()) }()
	h.reader.objects[h.reg.Credential].ResourceVersion = "opaque-0"
	close(resume)
	if err := <-first; err != ErrConnectionChanged {
		t.Fatal(err)
	}
	if err := <-second; err != nil {
		t.Fatal(err)
	}
	if len(h.logins) != 2 || old.revocations != 1 || len(h.dispatched) != 2 || h.dispatched[1] == old {
		t.Fatal("a stale credential reached dispatch")
	}
}

func TestDirectRebindingDoesNotChangeSession(t *testing.T) {
	h := setup(t, contracts.Cloud)
	if err := h.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	h.req.Project = "other-project"
	if err := h.run(t.Context()); err != ErrBindingImmutable {
		t.Fatal(err)
	}
	if h.logins[0].revocations != 0 || len(h.dispatched) != 1 {
		t.Fatal("denied request disrupted active login")
	}
	h.req.Project = h.reg.Scope.Project
	h.reg.Endpoint = "https://other-backend.invalid"
	for range 2 {
		if err := h.run(t.Context()); err != ErrBindingImmutable {
			t.Fatal(err)
		}
	}
	if len(h.logins) != 1 || len(h.dispatched) != 1 {
		t.Fatal("endpoint switched under stable connection ID")
	}
}

func TestCloseDuringDispatch(t *testing.T) {
	h := setup(t, contracts.Cloud)
	started, finish := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- h.pool.WithSession(t.Context(), h.req, func(context.Context, contracts.Compute) {
			close(started)
			<-finish
		})
	}()
	select {
	case <-started:
	case err := <-done:
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if h.pool.Close(ctx) != ErrRevocationPending || h.logins[0].revocations != 0 {
		t.Error("closed an active session")
	}
	close(finish)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	h.logins[0].blockRevocation = true
	if h.pool.Close(t.Context()) != ErrRevocationPending || h.run(t.Context()) != ErrAccessDenied {
		t.Fatal("reused quarantined session")
	}
	h.logins[0].blockRevocation = false
	if h.pool.Close(t.Context()) != nil {
		t.Fatal("revocation retry failed")
	}
	if h.pool.Close(t.Context()) != nil || h.logins[0].revocations != 2 || len(h.logins) != 1 {
		t.Fatal("non-idempotent close")
	}
}
