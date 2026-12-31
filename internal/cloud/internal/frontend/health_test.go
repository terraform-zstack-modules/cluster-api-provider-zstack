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
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

const healthLoopback = "127.0.0.1"

func probeCertificate(t *testing.T, offset time.Duration, use x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(offset)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{use}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: parsed}
}

func TestHealthRejectsInvalidClient(t *testing.T) {
	roots := x509.NewCertPool()
	valid := probeCertificate(t, 0, x509.ExtKeyUsageClientAuth)
	for name, cert := range map[string]tls.Certificate{
		"expired":       probeCertificate(t, -time.Hour, x509.ExtKeyUsageClientAuth),
		"not yet valid": probeCertificate(t, time.Hour, x509.ExtKeyUsageClientAuth),
		"server only":   probeCertificate(t, 0, x509.ExtKeyUsageServerAuth),
		"any use":       probeCertificate(t, 0, x509.ExtKeyUsageAny),
		"malformed":     {Certificate: [][]byte{{1}}, PrivateKey: valid.PrivateKey},
	} {
		t.Run(name, func(t *testing.T) {
			cert.Leaf = valid.Leaf // Only the actual wire DER is authoritative.
			if (Identity{Roots: roots, Certificate: cert}).Valid() {
				t.Error("unusable credential accepted")
			}
			probe := health(roots, cert, func(context.Context, string, string) (net.Conn, error) {
				t.Error("dialed with an unusable credential")
				return nil, context.Canceled
			})
			if r := probe(t.Context(), Target{Address: healthLoopback, Port: 6443}, "192.0.2.10"); r != c.InvalidRequest {
				t.Fatal("unexpected validation reason", r)
			}
		})
	}
}

func TestHealth(t *testing.T) {
	client := probeCertificate(t, 0, x509.ExtKeyUsageClientAuth)
	clients := x509.NewCertPool()
	clients.AddCert(client.Leaf)
	const candidate = "192.0.2.100"
	target := Target{Address: healthLoopback, Port: 6443}
	for _, tc := range []struct {
		name, frontend, body string
		code                 int
		expected             c.Reason
	}{
		{"healthy", target.Address, "ok\n", 200, c.NoFailure},
		{"wrong SAN", "192.0.2.10", "ok", 200, c.TransportFailure},
		{"redirect", target.Address, "ok", 302, c.InvalidResponse},
		{"unready", target.Address, "ok", 503, c.InvalidResponse},
		{"oversize", target.Address, "ok" + strings.Repeat(" ", 63), 200, c.InvalidResponse},
		{"not API", target.Address, "welcome", 200, c.InvalidResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/readyz" || r.Host != "127.0.0.1:6443" || len(r.TLS.VerifiedChains) == 0 || !r.TLS.PeerCertificates[0].Equal(client.Leaf) {
					t.Error("wrong probe or missing original credentials")
				}
				w.WriteHeader(tc.code)
				_, _ = fmt.Fprint(w, tc.body)
			}))
			srv.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clients, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
			srv.StartTLS()
			defer srv.Close()
			roots := x509.NewCertPool()
			roots.AddCert(srv.Certificate())
			probe := health(roots, client, func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr != candidate+":6443" {
					t.Error("probe was not direct")
				}
				return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
			})
			current := target
			current.Address = tc.frontend
			if reason := probe(t.Context(), current, candidate); reason != tc.expected {
				t.Fatal("wrong TLS health result", reason)
			}
		})
	}
}

func TestHealthRequiresCertificateRequest(t *testing.T) {
	client := probeCertificate(t, 0, x509.ExtKeyUsageClientAuth)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("one-way TLS received HTTP request") }))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	probe := health(roots, client, func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	})
	target := Target{Address: healthLoopback, Port: 6443}
	if r := probe(t.Context(), target, target.Address); r != c.TransportFailure {
		t.Fatal("one-way TLS accepted")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	id := Identity{Roots: roots, Certificate: client}
	if _, err := id.Handshake(ctx, a, target.Address, tls.VersionTLS12); err == nil || ctx.Err() == nil {
		t.Fatal("stalled handshake escaped deadline")
	}
}
