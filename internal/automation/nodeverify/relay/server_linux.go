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

// Package relay provides an unprivileged guest-side listener. This package
// has no platform or Kubernetes client, key enrollment or shell access.
package relay

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net/http"
	"time"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/guestobserver"
)

var errDenied = errors.New("ObserverRelayUnavailable")

// New requires a dedicated server identity and the currently approved
// client certificate digest. Replace the listener when either rotates.
func New(server tls.Certificate, ca *x509.CertPool, client [sha256.Size]byte) (*http.Server, error) {
	if ca == nil || client == ([sha256.Size]byte{}) || len(server.Certificate) == 0 || server.PrivateKey == nil {
		return nil, errDenied
	}
	leaf, err := x509.ParseCertificate(server.Certificate[0])
	if err != nil || leaf.IsCA || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		return nil, errDenied
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: ca.Clone(), SessionTicketsDisabled: true, VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.VerifiedChains) == 0 {
				return errDenied
			}
			peer := state.PeerCertificates[0]
			if peer.IsCA || len(peer.ExtKeyUsage) != 1 || peer.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth ||
				sha256.Sum256(peer.Raw) != client || bytes.Equal(peer.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo) {
				return errDenied
			}
			return nil
		}}
	srv := &http.Server{TLSConfig: cfg, Handler: handler{run: guestobserver.Run}, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 15 * time.Second,
		MaxHeaderBytes: 4096, ErrorLog: log.New(io.Discard, "", 0)}
	srv.SetKeepAlivesEnabled(false)
	return srv, nil
}

type handler struct {
	run func(context.Context, io.Reader, io.Writer) error
}

func (h handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 || r.RequestURI != "/capz.guest/v1" || r.Method != http.MethodPost ||
		r.Header.Get("Content-Type") != "application/json" || len(r.Header.Values("Content-Encoding")) != 0 || r.ContentLength <= 0 || r.ContentLength > wire.MaxBytes {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	var buf bytes.Buffer
	if h.run(ctx, r.Body, &buf) != nil || ctx.Err() != nil || buf.Len() > wire.MaxBytes {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(buf.Bytes())
}
