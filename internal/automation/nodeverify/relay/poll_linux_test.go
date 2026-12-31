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

package relay

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
)

func TestPodPoll(t *testing.T) {
	now := time.Now().Add(-time.Second)
	ch := wire.Challenge{Version: wire.Version, Nonce: strings.Repeat("a", 64), IssuedAt: now, ValidUntil: now.Add(time.Minute)}
	const uid = "c85a4e00-4c3d-4681-ac39-38f6f6b52440"
	const secret = "fixture-only"
	var peer atomic.Value
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.RequestURI != "/capz.guest/v1/"+uid || r.Header.Get("Authorization") != "Bearer "+secret {
			t.Error("incorrect route or token")
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			peer.Store(r.RemoteAddr)
			_ = json.NewEncoder(w).Encode(ch)
			return
		}
		b, err := io.ReadAll(r.Body)
		reply, e := wire.ParseResponse(b)
		if r.RemoteAddr != peer.Load() || err != nil || e != nil || reply.Nonce != ch.Nonce || bytes.Contains(b, []byte(secret)) {
			t.Error("invalid reply")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	h := handler{run: func(_ context.Context, _ io.Reader, out io.Writer) error {
		return json.NewEncoder(out).Encode(wire.Response{Version: ch.Version, Nonce: ch.Nonce, BootID: uid, ObservedAt: time.Now(), Outcome: wire.Pending, OriginalChannel: wire.Present})
	}}
	token := []byte(secret)
	if h.poll(t.Context(), srv.URL, uid, roots, token) != nil || !bytes.Equal(token, make([]byte, len(token))) {
		t.Fatal("valid poll or cleanup failed")
	}
	for _, bad := range []string{"http://example.invalid", srv.URL + "/unexpected", srv.URL + "?redirect=1"} {
		if h.poll(t.Context(), bad, uid, roots, []byte(secret)) != errDenied {
			t.Fatal("accepted unsafe origin")
		}
	}
	if h.poll(t.Context(), srv.URL, uid, x509.NewCertPool(), []byte(secret)) != errDenied {
		t.Fatal("accepted unknown server")
	}
}
