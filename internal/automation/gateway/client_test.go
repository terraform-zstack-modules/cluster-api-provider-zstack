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
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
)

func id(n int) string  { return fmt.Sprintf("%032x", n) }
func uid(n int) string { return fmt.Sprintf("09000000-0000-4000-b000-%012x", n) }

type fixture struct {
	server         atomic.Pointer[Server]
	auth           Authorization
	store          Store
	service        Service
	active         atomic.Int32
	calls          atomic.Int32
	badInspect     atomic.Bool
	lostActivation atomic.Bool
	requestHook    func(request) bool
}

func startFixture(t *testing.T, platform c.Platform) *fixture {
	t.Helper()
	return startFixtureWithHook(t, platform, nil)
}

func startFixtureWithHook(t *testing.T, platform c.Platform, hook func(request) bool) *fixture {
	t.Helper()
	scope := c.Scope{Namespace: "team", Platform: platform, Project: "project", ConnectionID: uid(1)}
	site := Site{Scope: scope, AccountUUID: id(2), PrincipalUUID: id(3), AccountType: "SubUser"}
	if platform == c.ZSvirt {
		site.AccountType = "Normal"
		site.PrincipalUUID = site.AccountUUID
	}
	op := c.Operation{Binding: c.Binding{Scope: scope, ClusterUID: uid(4), MachineUID: uid(5), VMUUID: id(6)}, ID: id(7), Action: c.Create}
	auth := Authorization{Site: site, Target: Target{RequestUID: uid(8), InfrastructureUID: uid(9), Create: op, Action: CreateVM, OperationID: op.ID},
		ApprovalID: id(10), ValidUntil: time.Now().UTC().Add(30 * time.Minute), LogDigest: "sha256:" + strings.Repeat("a", 64),
		LogValidUntil: time.Now().UTC().Add(10 * time.Minute), Capabilities: c.Allowed,
		Binding: webhook.SiteBinding{ConnectionID: scope.ConnectionID, PolicyUID: uid(11), PolicyGeneration: 1, CredentialResourceVersion: "2"}}
	f := &fixture{auth: auth, store: Store{API: fake.NewClientBuilder().Build(), Namespace: "protected"}}
	f.requestHook = hook
	srv := httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(10), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	ca := x509.NewCertPool()
	ca.AddCert(cert)
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	root := x509.NewCertPool()
	root.AddCert(srv.Certificate())
	f.service = Service{URL: srv.URL + "/issuer", Roots: root, ServerSPKI: sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo),
		Credential: tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: priv}}
	return f
}

func (f *fixture) serve(w http.ResponseWriter, r *http.Request) {
	if handler := f.server.Load(); handler != nil {
		handler.ServeHTTP(w, r)
		return
	}
	f.calls.Add(1)
	var q request
	if r.URL.Path != "/issuer" || r.Method != http.MethodPost || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 ||
		json.NewDecoder(r.Body).Decode(&q) != nil || q.Version != protocol {
		w.WriteHeader(403)
		return
	}
	a := response{Version: q.Version, Method: q.Method, Nonce: q.Nonce, Ref: q.Ref, ActiveSessions: new(int)}
	if q.Proposal != nil {
		raw, _ := json.Marshal(q.Proposal)
		digest := sha256.Sum256(raw)
		a.ProposalSHA256 = hex.EncodeToString(digest[:])
	}
	if f.requestHook != nil && !f.requestHook(q) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	switch q.Method {
	case issue:
		a.State = "Pending"
	case activate:
		a.State = "Active"
		*a.ActiveSessions = 1
		f.active.Add(1)
		if f.lostActivation.Load() {
			w.WriteHeader(503)
			return
		}
	case revoke:
		a.State = "Revoked"
		f.active.Store(0)
	case inspect:
		a.State = "Revoked"
		if f.badInspect.Load() {
			*a.ActiveSessions = 1
		}
	default:
		w.WriteHeader(403)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(a)
}

func (f *fixture) client(t *testing.T) *Client {
	t.Helper()
	cl, err := New(f.auth.Site, f.service, f.store, func(context.Context, Target) (Authorization, error) { return f.auth, nil })
	if err != nil {
		t.Fatal(err)
	}
	return cl
}

func TestScopedGrant(t *testing.T) {
	for _, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
		t.Run(string(platform), func(t *testing.T) {
			f := startFixture(t, platform)
			client := f.client(t)
			ctx := t.Context()
			create := f.auth.Target
			sent := 0
			use := func(ctx context.Context, ref Ref, target Target) error {
				deadline, ok := ctx.Deadline()
				if !ok || time.Until(deadline) > maxLease || ref.Site != f.auth.Site || target != f.auth.Target || f.active.Load() != 1 {
					t.Fatal("unbounded lease")
				}
				sent++
				return nil
			}
			f.auth.Target = Target{RequestUID: create.RequestUID, Action: ResolveCatalog}
			if err := client.With(ctx, f.auth.Target, use); err != nil {
				t.Fatal("project read rejected", err)
			}
			if err := client.With(ctx, create, use); err != ErrDenied {
				t.Fatal("catalog authorized write")
			}
			f.auth.Target = create
			if err := client.With(ctx, create, use); err != nil {
				t.Fatal(err)
			}
			// A new process and a rotated Secret cannot repeat a claimed intent.
			f.auth.Binding.CredentialResourceVersion = "3"
			client = f.client(t)
			if err := client.With(ctx, create, use); err != ErrDenied {
				t.Fatal("replayed")
			}
			view := create
			view.Action, view.ReadOf, view.TaskID = ReadOriginal, CreateVM, id(31)
			if err := client.With(ctx, view, use); err != ErrDenied {
				t.Fatal("inherited original read")
			}
			f.auth.Target = view
			f.auth.ApprovalID = id(32)
			f.auth.LogValidUntil = time.Time{}
			if err := client.With(ctx, view, use); err != nil {
				t.Fatal("independent read rejected", err)
			}
			cleanup := create
			cleanup.Action, cleanup.TagUUID, cleanup.OperationID = RemoveTag, id(33), id(34)
			if err := client.With(ctx, cleanup, use); err != ErrDenied {
				t.Fatal("read allowed cleanup")
			}
			f.auth.Target = cleanup
			f.auth.ApprovalID = id(35)
			if err := client.With(ctx, cleanup, use); err != nil {
				t.Fatal("separate cleanup rejected", err)
			}
			pending, err := f.store.Pending(ctx, f.auth.Site)
			if sent != 4 || f.active.Load() != 0 || len(pending) != 0 || err != nil {
				t.Fatal("session or dispatch count")
			}
		})
	}
}

func TestRejectBeforeIssue(t *testing.T) {
	for name, change := range map[string]func(*Authorization){
		"wrong account":              func(a *Authorization) { a.Site.PrincipalUUID = a.Site.AccountUUID },
		"stale report":               func(a *Authorization) { a.LogValidUntil = time.Time{} },
		"missing digest":             func(a *Authorization) { a.LogDigest = "" },
		"revoked":                    func(a *Authorization) { a.Capabilities = c.Denied },
		"unknown":                    func(a *Authorization) { a.Capabilities = c.Unverified },
		"expired":                    func(a *Authorization) { a.ValidUntil = time.Now() },
		"wrong project":              func(a *Authorization) { a.Target.Create.Binding.Scope.Project = "tenant-b" },
		"wrong connection":           func(a *Authorization) { a.Binding.ConnectionID = uid(92) },
		"single UID":                 func(a *Authorization) { a.Target.InfrastructureUID = "" },
		"unknown action":             func(a *Authorization) { a.Target.Action = "Expunge" },
		"wrong operation":            func(a *Authorization) { a.Target.OperationID = id(90) },
		"missing credential version": func(a *Authorization) { a.Binding.CredentialResourceVersion = "" },
	} {
		t.Run(name, func(t *testing.T) {
			f := startFixture(t, c.Cloud)
			cl := f.client(t)
			change(&f.auth)
			err := cl.With(t.Context(), f.auth.Target, func(context.Context, Ref, Target) error { t.Fatal("unexpected dispatch"); return nil })
			if err != ErrDenied || f.calls.Load() != 0 {
				t.Fatal("forbidden issuance")
			}
		})
	}
}

func TestRotationAndCancellation(t *testing.T) {
	for _, stage := range []int{2, 3} {
		f := startFixture(t, c.Cloud)
		client := f.client(t)
		n := 0
		client.resolve = func(context.Context, Target) (Authorization, error) {
			n++
			if n == stage {
				f.auth.Binding.CredentialResourceVersion = "5"
			}
			return f.auth, nil
		}
		err := client.With(t.Context(), f.auth.Target, func(context.Context, Ref, Target) error { t.Fatal("stale lease used"); return nil })
		if err != ErrDenied || f.active.Load() != 0 {
			t.Fatal("rotation failed")
		}
	}
	f := startFixture(t, c.ZSvirt)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err := f.client(t).With(ctx, f.auth.Target, func(context.Context, Ref, Target) error { cancel(); return errors.New("sensitive") })
	if err != ErrUncertain || f.active.Load() != 0 {
		t.Fatal("dispatch uncertainty or cancellation")
	}
}

func TestRecoverOriginalLoan(t *testing.T) {
	for _, method := range []string{revoke, inspect} {
		t.Run(method, func(t *testing.T) {
			var calls, mismatch atomic.Int32
			var original atomic.Value
			f := startFixtureWithHook(t, c.Cloud, func(q request) bool {
				if q.Method != revoke && q.Method != inspect {
					return true
				}
				if q.Ref != original.Load() || q.Proposal != nil || q.Command != nil {
					mismatch.Add(1)
				}
				return q.Method != method || calls.Add(1) > 1
			})
			sent := 0
			err := f.client(t).With(t.Context(), f.auth.Target, func(_ context.Context, ref Ref, _ Target) error {
				original.Store(ref)
				sent++
				return nil
			})
			rows, readErr := f.store.Pending(t.Context(), f.auth.Site)
			if err != nil || readErr != nil || len(rows) != 0 || sent != 1 || mismatch.Load() != 0 ||
				calls.Load() != 2 || f.calls.Load() != 5 || f.active.Load() != 0 {
				t.Fatalf("recovery %v, calls=%d, sent=%d, pending=%d", err, f.calls.Load(), sent, len(rows))
			}
		})
	}
}

func TestRecoverQueuedBehindDispatch(t *testing.T) {
	for _, method := range []string{issue, activate, revoke, inspect} {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			var calls atomic.Int32
			f := startFixtureWithHook(t, c.ZSvirt, func(q request) bool {
				if q.Method == method && calls.Add(1) == 1 {
					time.Sleep(3200 * time.Millisecond)
				}
				return true
			})
			sent := 0
			err := f.client(t).With(t.Context(), f.auth.Target, func(context.Context, Ref, Target) error {
				sent++
				return nil
			})
			if err != nil || calls.Load() != 1 || f.calls.Load() != 4 || sent != 1 {
				t.Fatalf("serialized dispatch interrupted loan: %v, calls=%d, sent=%d", err, f.calls.Load(), sent)
			}
		})
	}
}

func TestQueuedLoanKeepsOriginalDeadline(t *testing.T) {
	for _, method := range []string{issue, activate} {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			release := make(chan struct{})
			var queued atomic.Int32
			f := startFixtureWithHook(t, c.Cloud, func(q request) bool {
				if q.Method != method {
					return true
				}
				queued.Add(1)
				<-release
				return false
			})
			defer close(release)
			client := f.client(t)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			if method == issue {
				f.auth.ValidUntil = time.Now().UTC().Add(time.Second)
			}
			err := client.With(ctx, f.auth.Target, func(context.Context, Ref, Target) error {
				t.Fatal("dispatched past original deadline")
				return nil
			})
			rows, readErr := f.store.Pending(t.Context(), f.auth.Site)
			if queued.Load() != 1 || readErr != nil || len(rows) != 0 {
				t.Fatal("lost recovery or retried queued loan")
			}
			if method == issue && (err != ErrDenied || ctx.Err() != nil || time.Now().Before(f.auth.ValidUntil)) {
				t.Fatal("authorization deadline not enforced")
			}
			if method == activate && (err != ErrUncertain || ctx.Err() != context.DeadlineExceeded) {
				t.Fatal("caller deadline not enforced")
			}
		})
	}
}

func TestRecovery(t *testing.T) {
	f := startFixture(t, c.ZSvirt)
	f.badInspect.Store(true)
	err := f.client(t).With(t.Context(), f.auth.Target, func(context.Context, Ref, Target) error { return nil })
	if err != ErrRevocation {
		t.Fatal("missing revocation fence")
	}
	refs, err := f.store.Pending(t.Context(), f.auth.Site)
	if err != nil || len(refs) != 1 {
		t.Fatal("lost recovery ref")
	}
	f.badInspect.Store(false)
	client := f.client(t)
	if client.Recover(t.Context(), refs[0]) != nil {
		t.Fatal("restart could not revoke")
	}
	refs, err = f.store.Pending(t.Context(), f.auth.Site)
	if err != nil || len(refs) != 0 {
		t.Fatal("residual session")
	}
}

func TestTrust(t *testing.T) {
	f := startFixture(t, c.Cloud)
	f.service.URL = "http://example.invalid"
	if _, err := connect(f.service); err == nil {
		t.Fatal("untrusted issuer")
	}
	if data, err := json.Marshal(f.service); err != nil || string(data) != "{}" || fmt.Sprint(f.service) != "[redacted]" {
		t.Fatal("issuer leak")
	}
	f = startFixture(t, c.Cloud)
	f.service.ServerSPKI[0] ^= 1
	err := f.client(t).With(t.Context(), f.auth.Target, func(context.Context, Ref, Target) error { t.Fatal("wrong issuer"); return nil })
	if err == nil || f.calls.Load() != 0 {
		t.Fatal("untrusted issuer reached")
	}
}

func TestStableClaim(t *testing.T) {
	f := startFixture(t, c.Cloud)
	client := f.client(t)
	// Re-reading time from JSON removes monotonic data and can change Location.
	f.auth.ValidUntil = time.Now().Add(30 * time.Minute)
	client.resolve = func(context.Context, Target) (Authorization, error) {
		prior := f.auth
		f.auth.ValidUntil = f.auth.ValidUntil.In(time.FixedZone("east", 8*60*60))
		f.auth.LogValidUntil = f.auth.LogValidUntil.In(time.FixedZone("west", -5*60*60))
		return prior, nil
	}
	sent := 0
	dispatch := func(context.Context, Ref, Target) error { sent++; return nil }
	if err := client.With(t.Context(), f.auth.Target, dispatch); err != nil {
		t.Fatal("same instant rejected", err)
	}
	initial := f.auth
	for _, change := range []func(*Authorization){
		func(a *Authorization) { a.ApprovalID = id(100); a.Binding.PolicyGeneration++ },
		func(a *Authorization) { a.Target.Create.Binding.VMUUID = id(40) },
		func(a *Authorization) { a.Target.Create.ID = id(41); a.Target.OperationID = id(41) },
		func(a *Authorization) { a.Target.InfrastructureUID = uid(100) },
	} {
		f.auth = initial
		change(&f.auth)
		if err := f.client(t).With(t.Context(), f.auth.Target, dispatch); err != ErrDenied || sent != 1 {
			t.Fatal("intent rebound")
		}
	}
}

func TestLostActivation(t *testing.T) {
	f := startFixture(t, c.ZSvirt)
	f.lostActivation.Store(true)
	sent := 0
	dispatch := func(context.Context, Ref, Target) error { sent++; return nil }
	if err := f.client(t).With(t.Context(), f.auth.Target, dispatch); err != ErrUncertain || sent != 0 || f.active.Load() != 0 {
		t.Fatal("unknown activation escaped fence")
	}
	f.lostActivation.Store(false)
	f.auth.ApprovalID = id(45)
	if err := f.client(t).With(t.Context(), f.auth.Target, dispatch); err != ErrDenied {
		t.Fatal("lost acknowledgement replayed")
	}
	f.auth.Target.Action, f.auth.Target.ReadOf = ReadOriginal, CreateVM
	if err := f.client(t).With(t.Context(), f.auth.Target, dispatch); err != nil || sent != 1 {
		t.Fatal("readback unavailable", err)
	}
}

func TestOriginalScope(t *testing.T) {
	f := startFixture(t, c.ZSvirt)
	create := f.auth.Target
	scope := f.auth.Site.Scope
	for _, kind := range []Action{CreateVM, RemoveTag, StopVM, StartVM, RetireVM} {
		target := create
		target.Action = kind
		switch kind {
		case RemoveTag:
			target.TagUUID, target.OperationID = id(12), id(13)
		case StopVM, StartVM:
			target.OperationID = id(14)
		case RetireVM:
			target.RootUUID, target.OperationID = id(15), "retire-"+create.OperationID
		}
		if !target.valid(scope) {
			t.Fatal("valid operation rejected", kind)
		}
		target.TaskID = id(91)
		if target.valid(scope) {
			t.Fatal("query fields on write")
		}
		target.Action, target.ReadOf = ReadOriginal, kind
		if !target.valid(scope) {
			t.Fatal("task read rejected", kind)
		}
		target.ReadOf = ReadOriginal
		if target.valid(scope) {
			t.Fatal("unscoped readback")
		}
	}
}
