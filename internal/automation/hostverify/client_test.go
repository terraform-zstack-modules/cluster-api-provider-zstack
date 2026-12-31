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

package hostverify

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	a "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

func certificate(t *testing.T, usage x509.ExtKeyUsage, expired bool) tls.Certificate {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(7), NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Minute), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{usage}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	if expired {
		template.NotAfter = time.Now().Add(-time.Second)
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key, Leaf: leaf}
}

func attachment(platform c.Platform) Attachment {
	scope := c.Scope{Platform: platform, Project: "project", Namespace: "ns", ConnectionID: "connection"}
	b := c.Binding{Scope: scope, ClusterUID: "cluster", MachineUID: "machine", VMUUID: strings.Repeat("1", 32)}
	op := c.Operation{Binding: b, ID: strings.Repeat("2", 32), Action: c.Create}
	d := vm.Delivery{Create: op, Version: vm.DeliveryVersion{SecretUID: "do-not-transmit", ResourceVersion: "1", Channel: vm.UserData},
		NetworkID: strings.Repeat("3", 32), ImageID: strings.Repeat("4", 32)}
	subject := a.Subject{Delivery: d, MachineInfrastructureUID: "infra", NodeUID: "node", Account: strings.Repeat("5", 32),
		TagUUID: strings.Repeat("6", 32), BootID: "4f45c5b6-1c50-40fa-b431-792f583ab220"}
	return Attachment{HostID: "placement", OriginalTaskID: op.ID, Grant: a.Grant{Scope: scope, Operation: op, Receipt: c.NewReceipt(c.Completed, op.ID, c.NoFailure),
		Subject: subject, Principal: "authority", Revision: "v1", SessionID: "generation", ValidUntil: time.Now().Add(time.Minute)}}
}

type fixture struct {
	site           Site
	audit          []Audit
	entry          Attachment
	requests       atomic.Int32
	opened, closed int
}

func setup(t *testing.T, platform c.Platform, scenario string) *fixture {
	t.Helper()
	f := &fixture{entry: attachment(platform)}
	g := f.entry.Grant
	client := certificate(t, x509.ExtKeyUsageClientAuth, scenario == testExpiredLease)
	server := certificate(t, x509.ExtKeyUsageServerAuth, scenario == testExpiredService)
	srv := f.server(t, scenario)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	roots := x509.NewCertPool()
	roots.AddCert(server.Leaf)
	trust := x509.NewCertPool()
	trust.AddCert(client.Leaf)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: trust}
	if scenario == testOneWayTls {
		srv.TLS.ClientAuth = tls.NoClientCert
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	f.site = Site{
		Scope: g.Scope, Endpoint: srv.URL + "/read", Roots: roots, ServerSPKI: sha256.Sum256(server.Leaf.RawSubjectPublicKeyInfo), Authorizer: g.Principal,
		Resolve: func(context.Context, a.Subject) (Attachment, error) {
			entry := f.entry
			if scenario == "moved during read" && f.closed > 0 {
				entry.HostID = testOther
			}
			return entry, nil
		},
		Inspect: func(context.Context, a.Subject) (a.Readback, error) {
			return a.Readback{Scope: g.Scope, Subject: g.Subject, Instances: []c.Instance{{Binding: g.Operation.Binding, Protected: true, Running: true, State: c.Present}},
				Platform: vm.CopyUnreadable, ObservedAt: time.Now().UTC()}, nil
		},
		Open: func(context.Context, Attachment) (Lease, error) {
			f.opened++
			lease := Lease{Attachment: f.entry, Client: client, Close: func(ctx context.Context) error {
				f.closed++
				if scenario == "release failed" {
					return errors.New("private-error")
				}
				return ctx.Err()
			}}
			if scenario == testForeignLease {
				lease.Attachment.Grant.Scope.Project = "another"
			}
			if scenario == testPartialLease {
				return lease, errors.New("private-error")
			}
			return lease, nil
		},
		Record: func(_ context.Context, event Audit) error {
			f.audit = append(f.audit, event)
			if scenario == "audit lost" && len(f.audit) > 1 {
				return errors.New("private-error")
			}
			return nil
		},
	}
	if scenario == testWrongPin {
		f.site.ServerSPKI[0] ^= 1
	}
	return f
}

func TestHost(t *testing.T) {
	for _, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
		for _, scenario := range []string{"verified", "missing observer", "redirect", "lost channel", "stale nonce", "guest unknown", "guest only",
			"wrong task", "wrong VM", "tenant substitution", "migration", "reattached", "expired session", "old transaction", "extra fields",
			testOneWayTls, "moved during read", "release failed", testForeignLease, testPartialLease, "audit lost", testWrongPin, testExpiredLease, testExpiredService} {
			t.Run(string(platform)+"/"+scenario, func(t *testing.T) {
				f := setup(t, platform, scenario)
				client, err := New(f.site)
				if err != nil {
					t.Fatal(err)
				}
				e, err := client.Collect(t.Context(), f.entry.Grant.Subject)
				if f.opened != 1 || f.closed != 1 || len(f.audit) < 2 || f.audit[0].ID != f.audit[1].ID || f.audit[0].Result != "Started" {
					t.Fatal("session or audit leak")
				}
				if scenario == "verified" {
					if err != nil || e.Subject != f.entry.Grant.Subject || e.Platform != vm.CopyUnreadable || e.Guest != vm.CopyReadable ||
						f.audit[1].Result != "Observed" {
						t.Fatal("independent copy states lost", err)
					}
				} else if f.audit[len(f.audit)-1].Result != testUnknown || err == nil || e != (a.Evidence{}) || strings.Contains(err.Error(), "private-error") {
					t.Fatal("untrusted evidence")
				}
				switch scenario {
				case testWrongPin, testExpiredLease, testExpiredService, testOneWayTls, testForeignLease, testPartialLease:
					if f.requests.Load() != 0 {
						t.Fatal("submitted before authentication")
					}
				default:
					if f.requests.Load() != 1 {
						t.Fatal("unexpected retry")
					}
				}
			})
		}
	}
}

func TestNoEndpointOrForeignRequest(t *testing.T) {
	f := setup(t, c.Cloud, "verified")
	for _, url := range []string{"", "http://localhost/read", "https://user:token@localhost/read", "https://localhost/read?x=token"} {
		cfg := f.site
		cfg.Endpoint = url
		if _, err := New(cfg); err == nil {
			t.Fatal("untrusted endpoint")
		}
	}
	client, err := New(f.site)
	if err != nil {
		t.Fatal(err)
	}
	s := f.entry.Grant.Subject
	s.Delivery.Create.Binding.Scope.Project = testOther
	if _, err = client.Collect(t.Context(), s); err == nil || f.opened != 0 || f.requests.Load() != 0 {
		t.Fatal("cross-project request dispatched")
	}
}

func TestBoundedCancellation(t *testing.T) {
	f := setup(t, c.Cloud, "verified")
	resolve, open, record := f.site.Resolve, f.site.Open, f.site.Record
	check := func(ctx context.Context, max time.Duration) {
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > max || ctx.Err() != nil {
			t.Fatal("invalid callback context")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f.site.Resolve = func(ctx context.Context, s a.Subject) (Attachment, error) {
		check(ctx, 20*time.Second)
		return resolve(ctx, s)
	}
	f.site.Record = func(ctx context.Context, event Audit) error {
		check(ctx, 20*time.Second)
		if event.Result == testUnknown {
			check(ctx, 3*time.Second)
		}
		return record(ctx, event)
	}
	f.site.Open = func(ctx context.Context, x Attachment) (Lease, error) {
		check(ctx, 20*time.Second)
		lease, err := open(ctx, x)
		closeLease := lease.Close
		lease.Close = func(ctx context.Context) error {
			check(ctx, 3*time.Second)
			return closeLease(ctx)
		}
		cancel()
		return lease, err
	}
	client, err := New(f.site)
	if err != nil {
		t.Fatal(err)
	}
	subject := f.entry.Grant.Subject
	subject.Delivery.Create.ID = "sensitive-input"
	if _, err = client.Collect(ctx, subject); err == nil || len(f.audit) != 0 {
		t.Fatal("audit accepted invalid operation ID")
	}
	if _, err = client.Collect(ctx, f.entry.Grant.Subject); err == nil || f.closed != 1 || len(f.audit) != 2 || f.audit[1].Result != testUnknown || f.requests.Load() != 0 {
		t.Fatal("cancellation escaped cleanup")
	}
}

func (f *fixture) server(t *testing.T, scenario string) *httptest.Server {
	t.Helper()
	g := f.entry.Grant
	return httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.requests.Add(1)
		raw, err := io.ReadAll(r.Body)
		var q request
		if err != nil || json.Unmarshal(raw, &q) != nil || q.Version != protocol || q.Operation != g.Operation.ID || len(q.ID) != 32 ||
			r.Method != http.MethodPost || r.URL.Path != "/read" || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 ||
			strings.Contains(string(raw), g.Operation.Binding.VMUUID) || strings.Contains(string(raw), string(g.Subject.Delivery.Version.SecretUID)) {
			t.Error("invalid request or identity disclosure")
			w.WriteHeader(400)
			return
		}
		if scenario == "missing observer" {
			w.WriteHeader(404)
			return
		}
		if scenario == "redirect" {
			http.Redirect(w, r, "/forbidden", http.StatusTemporaryRedirect)
			return
		}
		if scenario == "lost channel" {
			w.WriteHeader(503)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		response := wire.Response{Version: wire.Version, Nonce: q.Challenge.Nonce, BootID: g.Subject.BootID, Outcome: wire.Consumed,
			OriginalChannel: wire.Present, ObservedAt: time.Now().UTC()}
		if scenario == "stale nonce" {
			response.Nonce = strings.Repeat("b", 64)
		}
		if scenario == "guest unknown" {
			response.OriginalChannel = wire.Unknown
		}
		if scenario == "guest only" {
			_ = json.NewEncoder(w).Encode(response)
			return
		}
		data, err := json.Marshal(response)
		if err != nil {
			t.Error("invalid response")
			return
		}
		p := proof{Version: protocol, ID: q.ID, Task: g.Receipt.TaskID(), HostID: f.entry.HostID, SessionID: g.SessionID, Subject: g.Subject,
			ValidUntil: time.Now().Add(30 * time.Second), Response: data}
		switch scenario {
		case "wrong task":
			p.Task = testOther
		case "wrong VM":
			p.Subject.Delivery.Create.Binding.VMUUID = g.Subject.TagUUID
		case "tenant substitution":
			p.Subject.Delivery.Create.Binding.Scope.Project = "another"
		case "migration":
			p.HostID = testPrevious
		case "reattached":
			p.SessionID = testPrevious
		case "expired session":
			p.ValidUntil = time.Now().Add(-time.Second)
		case "old transaction":
			p.ID = testPrevious
		case "extra fields":
			_, _ = w.Write([]byte(`{"trusted":true,"secret":"private-error"}`))
			return
		}
		if json.NewEncoder(w).Encode(p) != nil {
			t.Error("write failed")
		}
	}))
}

const testExpiredLease = "expired lease"

const testExpiredService = "expired service"

const testOther = "other"

const testPrevious = "previous"

const testOneWayTls = "one way TLS"

const testForeignLease = "foreign lease"

const testPartialLease = "partial lease"

const testWrongPin = "wrong pin"

const testUnknown = "Unknown"

func TestReceiptBinding(t *testing.T) {
	for _, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
		f := setup(t, platform, "success")
		cl, err := New(f.site)
		if err != nil {
			t.Fatal(err)
		}
		g := f.entry.Grant
		another := c.NewReceipt(c.Completed, strings.Repeat("a", 32), c.NoFailure)
		if Completed(g.Operation, another) != (platform == c.Cloud) || !Completed(g.Operation, c.NewReceipt(c.Completed, "", c.NoFailure)) || Completed(g.Operation, c.NewReceipt(c.Completed, "invalid", c.NoFailure)) {
			t.Fatal("task format")
		}
		if _, e := cl.CollectForReceipt(t.Context(), g.Subject, another); e == nil || f.opened != 0 {
			t.Fatal("unrelated receipt")
		}
		if _, e := cl.CollectForReceipt(t.Context(), g.Subject, g.Receipt); e != nil {
			t.Fatal(e)
		}
	}
}
