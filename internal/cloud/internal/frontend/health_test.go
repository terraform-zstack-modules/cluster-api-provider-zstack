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
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

func TestHealth(t *testing.T) {
	const candidate = "192.0.2.100"
	target := Target{Address: "127.0.0.1", Port: 6443}
	for _, tc := range []struct {
		name, frontend, body string
		code                 int
		expected             c.Reason
	}{
		{"healthy", target.Address, "ok\n", 200, c.NoFailure},
		{"wrong SAN", "192.0.2.10", "ok", 200, c.TransportFailure},
		{"redirect", target.Address, "ok", 302, c.InvalidResponse},
		{"unready", target.Address, "ok", 503, c.InvalidResponse},
		{"not API", target.Address, "welcome", 200, c.InvalidResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/readyz" || r.Host != "127.0.0.1:6443" || len(r.TLS.PeerCertificates) == 0 {
					t.Error("wrong probe or missing original credentials")
				}
				w.WriteHeader(tc.code)
				_, _ = fmt.Fprint(w, tc.body)
			}))
			srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS12}
			srv.StartTLS()
			defer srv.Close()
			roots := x509.NewCertPool()
			roots.AddCert(srv.Certificate())
			probe := health(roots, srv.TLS.Certificates[0], func(ctx context.Context, network, addr string) (net.Conn, error) {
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
