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
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
)

func TestRelayBoundaries(t *testing.T) {
	for _, scenario := range []string{"valid", "no auth", "old tls", "wrong path", "too large", "unknown", unavailable} {
		t.Run(scenario, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/capz.guest/v1", strings.NewReader("challenge"))
			r.Header.Set("Content-Type", "application/json")
			r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, VerifiedChains: [][]*x509.Certificate{{}}}
			switch scenario {
			case "no auth":
				r.TLS = nil
			case "old tls":
				r.TLS.Version = tls.VersionTLS12
			case "wrong path":
				r.RequestURI += "?name=other"
			case "too large":
				r.ContentLength = wire.MaxBytes + 1
			case "unknown":
				r.Header.Set("Content-Encoding", "gzip")
			}
			w := httptest.NewRecorder()
			calls := 0
			h := handler{run: func(_ context.Context, _ io.Reader, out io.Writer) error {
				calls++
				if scenario == unavailable {
					return errors.New("private")
				}
				_, err := io.WriteString(out, "response")
				return err
			}}
			h.ServeHTTP(w, r)
			switch scenario {
			case "valid":
				if calls != 1 || w.Code != 200 || w.Body.String() != "response" {
					t.Fatal("not relayed")
				}
			case unavailable:
				if calls != 1 || w.Code != 503 || w.Body.Len() != 0 {
					t.Fatal("untrusted detail")
				}
			default:
				if calls != 0 || w.Code != 403 {
					t.Fatal("unrestricted observer")
				}
			}
		})
	}
}

const unavailable = "unavailable"
