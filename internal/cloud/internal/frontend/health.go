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
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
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
		id := Identity{Roots: roots, Certificate: cert}
		if !front.Is4() || !ip.Is4() || t.Port != 6443 || !id.Valid() {
			return c.InvalidRequest
		}
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		tr := &http.Transport{DisableKeepAlives: true, DisableCompression: true,
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				raw, err := dial(ctx, "tcp", net.JoinHostPort(address, "6443"))
				if err != nil {
					return nil, err
				}
				return id.Handshake(ctx, raw, t.Address, tls.VersionTLS12)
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
		if !id.Valid() {
			return c.PermissionDenied
		}
		return c.NoFailure
	}
}

// Identity is a single pinned client credential and a dedicated trust bundle.
type Identity struct {
	Roots       *x509.CertPool  `json:"-"`
	Certificate tls.Certificate `json:"-"`
}

func (Identity) String() string   { return "[redacted]" }
func (Identity) GoString() string { return "[redacted]" }

func (id Identity) Valid() bool {
	return id.clientLeaf() != nil
}

// A peer may request a certificate without verifying its purpose or lifetime.
// Check the DER sent on the wire, not a caller-provided Leaf cache.
func (id Identity) clientLeaf() *x509.Certificate {
	if id.Roots == nil || len(id.Certificate.Certificate) == 0 || id.Certificate.PrivateKey == nil {
		return nil
	}
	leaf, err := x509.ParseCertificate(id.Certificate.Certificate[0])
	now := time.Now()
	if err != nil || leaf.IsCA || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) ||
		!slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) ||
		leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil
	}
	return leaf
}

// Handshake requires the peer to request our certificate before allowing
// HTTP traffic. Server-side authorization must still be verified separately.
func (id Identity) Handshake(ctx context.Context, raw net.Conn, name string, minVersion uint16) (net.Conn, error) {
	id.Certificate.Leaf = id.clientLeaf()
	if id.Certificate.Leaf == nil || name == "" || minVersion < tls.VersionTLS12 {
		_ = raw.Close()
		return nil, errors.New("invalid endpoint identity")
	}
	requested := false
	conn := tls.Client(raw, &tls.Config{MinVersion: minVersion, RootCAs: id.Roots, ServerName: name,
		GetClientCertificate: func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if err := info.SupportsCertificate(&id.Certificate); err != nil {
				return nil, err
			}
			requested = true
			return &id.Certificate, nil
		}})
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	if !requested || !time.Now().Before(id.Certificate.Leaf.NotAfter) {
		_ = raw.Close()
		return nil, errors.New("client certificate not requested or expired")
	}
	return conn, nil
}
