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

// Package pinned opens one authenticated TLS channel without asserting
// anything about VM identity, guest contents or host provenance.
package pinned

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"time"
)

var errDenied = errors.New("PinnedTransportDenied")

// New creates a single-use transport. Verify runs after CA and SPKI checks,
// before presenting a client certificate.
// Use one TLS connection per challenge. Reject even a correctly pinned HTTPS
// server if it does not request the dedicated client credential.
func New(name string, roots *x509.CertPool, pin [sha256.Size]byte, client tls.Certificate, verify func(*x509.Certificate) error) (*http.Transport, time.Time, error) {
	if roots == nil || name == "" || len(client.Certificate) == 0 || client.PrivateKey == nil {
		return nil, time.Time{}, errDenied
	}
	leaf, err := x509.ParseCertificate(client.Certificate[0])
	now := time.Now()
	if err != nil || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) || leaf.IsCA ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth ||
		sha256.Sum256(leaf.RawSubjectPublicKeyInfo) == pin {
		return nil, time.Time{}, errDenied
	}
	tr := &http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 8192,
		ResponseHeaderTimeout: 10 * time.Second}
	tr.DialTLSContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		requested := false
		config := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: name,
			VerifyConnection: func(state tls.ConnectionState) error {
				if len(state.VerifiedChains) == 0 || sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != pin {
					return errDenied
				}
				if verify != nil {
					return verify(state.PeerCertificates[0])
				}
				return nil
			},
			GetClientCertificate: func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
				if info.SupportsCertificate(&client) != nil {
					return nil, errDenied
				}
				requested = true
				return &client, nil
			},
		}
		dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: config}
		conn, err := dialer.DialContext(ctx, network, address)
		if err != nil {
			return nil, errDenied
		}
		if !requested {
			_ = conn.Close()
			return nil, errDenied
		}
		return conn, nil
	}
	return tr, leaf.NotAfter, nil
}
