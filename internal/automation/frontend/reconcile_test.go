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

package frontend

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"math/big"
	"sync/atomic"

	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

type holds struct{ lease.Lease }

func (h holds) Current(context.Context, *approval.Plan) (lease.Lease, error)   { return h.Lease, nil }
func (h holds) Retiring(context.Context, approval.Target) (lease.Lease, error) { return h.Lease, nil }

func scoped() session {
	l := lease.Lease{Binding: lease.Binding{RequestUID: "request", ClusterUID: "cluster", InfrastructureUID: "infra"}, ReservationRevision: "revision", Namespace: "ns", Name: "name"}
	l.Port = 6443
	l.AccountUUID = "account"
	g := cloud.Grant{GrantID: "grant", DelegateMembers: true, Target: l.Target(), ValidUntil: time.Now().Add(time.Minute), Plan: cloud.Plan{ID: "plan", New: cloud.Member{NICID: "nic"}}}
	ref := approval.Target{UID: l.RequestUID}
	ref.Key.Namespace, ref.Key.Name = l.Namespace, l.Name
	return session{Controller: Controller{Authority: holds{l}}, ref: ref, plan: &approval.Plan{Target: ref}, pin: Delegation{Binding: l.Binding, Grant: g, AccountUUID: l.AccountUUID, ReservationRevision: l.ReservationRevision}}
}

func TestLeaseScope(t *testing.T) {
	ctx := t.Context()
	s := scoped()
	if !s.authorized(ctx) {
		t.Fatal("valid hold rejected")
	}
	for _, change := range []func(*session){
		func(s *session) { s.pin.Binding.RequestUID = "recreated" },
		func(s *session) { s.pin.Binding.InfrastructureUID = "replaced" },
		func(s *session) { s.pin.Binding.ClusterUID = "new" },
		func(s *session) { s.pin.AccountUUID = "other" },
		func(s *session) { s.pin.ReservationRevision = "stale" },
		func(s *session) { s.pin.Grant.Target.ListenerID = "other-listener" },
		func(s *session) { s.pin.Grant.DelegateMembers = false },
		func(s *session) { s.pin.Grant.ValidUntil = time.Now() },
		func(s *session) { s.pin.Retiring = true; s.plan = nil },
		func(s *session) { s.plan = nil },
	} {
		bad := s
		change(&bad)
		if bad.authorized(ctx) {
			t.Fatal("untrusted hold accepted")
		}
	}
	s.pin.Retiring = true
	s.plan = nil
	s.pin.Grant.Plan.Old = s.pin.Grant.Plan.New
	s.pin.Grant.Plan.New = cloud.Member{}
	if !s.authorized(ctx) {
		t.Fatal("retirement rejected")
	}
}

func TestReceipt(t *testing.T) {
	s := scoped()
	g := s.pin.Grant
	q := Request{Expected: s.pin}
	out := Reply{Current: s.pin, Added: new(bool), Removed: new(bool), Snapshot: cloud.Snapshot{Target: g.Target, GrantID: g.GrantID, Exclusive: true, PassThrough: true, DelegateMembers: true, Revision: "v1", Members: []cloud.Member{g.Plan.New}}}
	if out.check(q) != c.Conflict {
		t.Fatal("adopted another writer's member")
	}
	*out.Added = true
	out.Current.Grant.ValidUntil = g.ValidUntil.In(time.FixedZone("offset", 3600))
	if out.check(q) != c.NoFailure {
		t.Fatal("equivalent grant rejected")
	}
	q.Change = &cloud.Change{Add: true, Revision: "v1"}
	if out.check(q) != c.InvalidResponse {
		t.Fatal("stale revision")
	}
	q.Change.Revision = "v0"
	if out.check(q) != c.NoFailure {
		t.Fatal("lost receipt")
	}
	out.Current.AccountUUID = "other"
	if out.check(q) != c.ScopeMismatch {
		t.Fatal("wrong account")
	}
}

func TestWireFailsClosed(t *testing.T) {
	for _, code := range []int{200, 307, 403, 409, 503} {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "https://example.invalid/")
			w.WriteHeader(code)
			_, _ = w.Write([]byte(`{"Nonce":"duplicate","Nonce":"second"}`))
		}))
		srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert}
		srv.StartTLS()
		s := scoped()
		s.Origin = srv.URL
		cfg := srv.Client().Transport.(*http.Transport).TLSClientConfig
		s.Listener = Credentials{Roots: cfg.RootCAs, Certificate: testClient(t)}
		_, r := s.Read(t.Context(), s.pin.Grant.Target)
		srv.Close()
		want := c.InvalidResponse
		if code == 409 {
			want = c.Conflict
		}
		if code == 403 {
			want = c.PermissionDenied
		}
		if r != want {
			t.Fatalf("code %d reason %d", code, r)
		}
	}
}

func TestNoBodyOnOneWayTLS(t *testing.T) {
	var received atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { received.Store(true) }))
	defer srv.Close()
	s := scoped()
	s.Origin = srv.URL
	s.Listener = Credentials{Roots: srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs, Certificate: testClient(t)}
	_, r := s.Read(t.Context(), s.pin.Grant.Target)
	if r != c.TransportFailure || received.Load() {
		t.Fatal("one-way TLS accepted")
	}
	if fmt.Sprintf("%+v %#v", s.Listener, s.Listener) != "[redacted] [redacted]" {
		t.Fatal("unsafe formatting")
	}
}

func testClient(t *testing.T) tls.Certificate {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
