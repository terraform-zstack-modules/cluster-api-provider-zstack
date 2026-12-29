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

package cleanup

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDeleteJobSession(t *testing.T) {
	for _, test := range []struct {
		name   string
		status int
		body   string
		want   error
	}{
		{"completed", 200, "{}", nil},
		{"expired", 503, `{"error":{"code":"ID.1001"}}`, errUncertain},
		{"negative", 200, `{"success":false}`, errUncertain},
		{"timeout", 202, "", errUncertain},
	} {
		t.Run(test.name, func(t *testing.T) {
			var writes, reads atomic.Int32
			var job atomic.Value
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "OAuth original" || r.Header.Get("X-Session-Id") != "original" {
					t.Error("original loan missing")
				}
				switch r.Method {
				case http.MethodDelete:
					writes.Add(1)
					path := "/zstack/v1/api-jobs/" + r.Header.Get("X-Job-UUID")
					job.Store(path)
					w.WriteHeader(http.StatusAccepted)
					_, _ = fmt.Fprintf(w, `{"location":"https://untrusted.invalid%s"}`, path)
				case http.MethodGet:
					if r.URL.RequestURI() != job.Load() {
						t.Error("foreign job")
					}
					if reads.Add(1) == 1 {
						w.WriteHeader(http.StatusAccepted)
						return
					}
					w.WriteHeader(test.status)
					_, _ = w.Write([]byte(test.body))
				default:
					t.Error("unexpected method")
				}
			}))
			defer server.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			err := Submit(ctx, server.Client(), server.URL, "original", strings.Repeat("c", 32), strings.Repeat("d", 32))
			if !errors.Is(err, test.want) || reads.Load() < 2 || writes.Load() != 1 {
				t.Fatalf("err=%v writes=%d reads=%d", err, writes.Load(), reads.Load())
			}
		})
	}
}
