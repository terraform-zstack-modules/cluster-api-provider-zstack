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
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

// HTTPSHealth uses the original client identity and frontend IP SAN even
// when dialing a candidate directly. It does not follow redirects or use a proxy.
func HTTPSHealth(roots *x509.CertPool, cert tls.Certificate) func(context.Context, Target, string) c.Reason {
	return health(roots, cert, (&net.Dialer{}).DialContext)
}

func health(roots *x509.CertPool, cert tls.Certificate, dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, Target, string) c.Reason {
	return func(ctx context.Context, t Target, address string) c.Reason {
		front, _ := netip.ParseAddr(t.Address)
		ip, _ := netip.ParseAddr(address)
		if !front.Is4() || !ip.Is4() || t.Port != 6443 || roots == nil || len(cert.Certificate) == 0 || cert.PrivateKey == nil {
			return c.InvalidRequest
		}
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{cert},
			MinVersion: tls.VersionTLS12, ServerName: t.Address}, DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dial(ctx, "tcp", net.JoinHostPort(address, "6443"))
			}}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+t.Address+":6443/readyz", nil)
		if err != nil {
			return c.InvalidRequest
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			return c.TransportFailure
		}
		defer func() { _ = resp.Body.Close() }()
		data, err := io.ReadAll(io.LimitReader(resp.Body, 65))
		if err != nil || len(data) > 64 || resp.StatusCode != http.StatusOK || strings.TrimSpace(string(data)) != "ok" {
			return c.InvalidResponse
		}
		return c.NoFailure
	}
}
