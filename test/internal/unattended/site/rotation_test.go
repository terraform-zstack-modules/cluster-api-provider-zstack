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

package site

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"k8s.io/client-go/rest"
)

func TestObserverRotation(t *testing.T) {
	dir, root := private(t)
	path := filepath.Join(dir, "observer.token")
	calls := 0
	rt, err := newObserverTransport(root, http.DefaultTransport, func(_ context.Context, _ http.RoundTripper) bool {
		calls++
		return calls != 2
	})
	if err != nil {
		t.Fatal(err)
	}
	token := func(body string) string {
		return "header." + base64.RawURLEncoding.EncodeToString([]byte(body)) + ".signature"
	}
	first := token(`{"aud":["management"]}`)
	second := token(`{"aud":["management"],"v":2}`)
	for i, test := range []struct {
		raw   string
		ok    bool
		calls int
	}{
		{first, true, 1}, {first, true, 1}, {"malformed", false, 1}, {token(`{"aud":[]}`), false, 1},
		{token(`{"aud":["workload"]}`), false, 1}, {second, false, 2}, {second, true, 3}, {first, false, 3},
	} {
		if os.WriteFile(path, []byte(test.raw), 0600) != nil {
			t.Fatal(i)
		}
		_, e := rt.current(t.Context())
		if (e == nil) != test.ok || calls != test.calls {
			t.Fatalf("rotation step %d", i)
		}
	}
	if os.Remove(path) != nil || os.Symlink("other", path) != nil {
		t.Fatal("fixture")
	}
	if _, err := rt.current(t.Context()); err == nil {
		t.Fatal("followed symlink")
	}
}

// The replacement must pass both API challenges, even on the same CA.
func TestObserverReplacementIdentity(t *testing.T) {
	pins := observerPins{Namespace: "control", Name: "capz-site-observer", UID: "sa-original", SystemUID: "system-original"}
	for _, tc := range []struct {
		user, uid, system string
		pass              bool
	}{
		{pins.Name, pins.UID, pins.SystemUID, true},
		{"other", pins.UID, pins.SystemUID, false},
		{pins.Name, "sa-replaced", pins.SystemUID, false},
		{pins.Name, pins.UID, "system-clone", false},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/apis/authentication.k8s.io/v1/selfsubjectreviews":
				user := map[string]string{"username": "system:serviceaccount:control:" + tc.user, "uid": tc.uid}
				_ = json.NewEncoder(w).Encode(map[string]any{"apiVersion": "authentication.k8s.io/v1", "kind": "SelfSubjectReview", "status": map[string]any{"userInfo": user}})
			case "/api/v1/namespaces/kube-system":
				_ = json.NewEncoder(w).Encode(map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]string{"uid": tc.system, "name": "kube-system"}})
			default:
				t.Error("unexpected API")
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		valid := authenticatedObserver(t.Context(), pins, &rest.Config{Host: srv.URL}, srv.Client())
		srv.Close()
		if valid != tc.pass {
			t.Error("unverified observer or management namespace")
		}
	}
}
