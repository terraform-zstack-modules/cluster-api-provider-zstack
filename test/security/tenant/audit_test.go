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

package tenant

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"

	"k8s.io/client-go/rest"
)

const sensitive = "synthetic-capz-secret-canary-7ac71e"

// Record response IDs, never Authorization headers, request bodies or URLs.
type trace struct {
	mu     sync.Mutex
	id     string
	status int
}
type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func (tr *trace) attach(cfg *rest.Config) {
	cfg.Wrap(func(next http.RoundTripper) http.RoundTripper {
		return roundTrip(func(req *http.Request) (*http.Response, error) {
			resp, err := next.RoundTrip(req)
			if resp != nil {
				tr.mu.Lock()
				tr.id, tr.status = resp.Header.Get("Audit-ID"), resp.StatusCode
				tr.mu.Unlock()
			}
			return resp, err
		})
	})
}

type expectation struct {
	user, verb, resource, namespace, name string
	code                                  int
}
type evidence map[string]expectation

func clean(t *testing.T, source string, data []byte) {
	t.Helper()
	for _, value := range []string{sensitive, base64.StdEncoding.EncodeToString([]byte(sensitive))} {
		if bytes.Contains(data, []byte(value)) {
			t.Fatalf("sensitive marker in %s", source)
		}
	}
}

func (e evidence) verify(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("cannot read API audit log")
	}
	clean(t, "audit", data)
	scanner := bufio.NewScanner(bytes.NewReader(data))
	matched := 0
	for scanner.Scan() {
		var event struct {
			AuditID, Level, Stage, Verb, StageTimestamp string
			User                                        struct{ Username string }
			ObjectRef                                   struct{ Resource, Namespace, Name string }
			ResponseStatus                              struct{ Code int }
			RequestObject, ResponseObject               json.RawMessage
		}
		if json.Unmarshal(scanner.Bytes(), &event) != nil || event.Level != "Metadata" ||
			event.RequestObject != nil || event.ResponseObject != nil {
			t.Fatal("invalid audit metadata or body present")
		}
		expected, ok := e[event.AuditID]
		if !ok {
			continue
		}
		ref := event.ObjectRef
		if event.Stage != "ResponseComplete" || event.StageTimestamp == "" ||
			event.User.Username != expected.user || event.Verb != expected.verb ||
			ref.Resource != expected.resource || ref.Namespace != expected.namespace || ref.Name != expected.name ||
			event.ResponseStatus.Code != expected.code {
			t.Fatalf("audit mismatch for %+v", expected)
		}
		delete(e, event.AuditID)
		matched++
	}
	if scanner.Err() != nil || matched == 0 || len(e) != 0 {
		t.Fatalf("audit coverage incomplete: matched %d, missing %d", matched, len(e))
	}
	t.Logf("verified %d management API responses against audit IDs", matched)
}

func (a actor) check(t *testing.T, verb, resource, ns, name string, code int, err error) {
	t.Helper()
	if err != nil {
		clean(t, "API error", []byte(err.Error()))
	}
	if (err == nil) != (code < 400) {
		t.Fatalf("unexpected result for %s %s %s", a.user, verb, resource)
	}
	a.capture.mu.Lock()
	defer a.capture.mu.Unlock()
	id := a.capture.id
	_, dup := a.expected[id]
	if id == "" || dup || a.capture.status != code {
		t.Fatalf("unexpected response for %s %s %s (code %d, expected %d)", a.user, verb, resource, a.capture.status, code)
	}
	a.expected[id] = expectation{a.user, verb, resource, ns, name, code}
}

func scanOutput(t *testing.T, log string) {
	t.Helper()
	b, err := os.ReadFile(log)
	if err != nil || strings.TrimSpace(string(b)) == "" {
		t.Error("missing API server log")
		return
	}
	clean(t, "API server log", b)
}
