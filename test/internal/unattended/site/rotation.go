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
	"os"
	"slices"
	"strings"
	"sync"

	u "github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/unattended"
	"k8s.io/client-go/transport"
)

// API authentication verifies the signature, expiration and service account.
// Pin the original audience set as well. Never fall back to a stale token.
type observerTransport struct {
	mu              sync.Mutex
	path            string
	origin          os.FileInfo
	base, currentRT http.RoundTripper
	authenticate    func(context.Context, http.RoundTripper) bool
	audience        []string
	last            string
	retired         map[string]bool
}

func newObserverTransport(root *os.Root, base http.RoundTripper, authenticate func(context.Context, http.RoundTripper) bool) (*observerTransport, error) {
	info, err := root.Stat(".")
	if err != nil {
		return nil, ErrObservation
	}
	return &observerTransport{path: root.Name(), origin: info, base: base, authenticate: authenticate, retired: map[string]bool{}}, nil
}

func audiences(token string) []string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[2] == "" {
		return nil
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	var claims struct {
		Audience []string `json:"aud"`
	}
	if json.Unmarshal(payload, &claims) != nil || len(claims.Audience) == 0 {
		return nil
	}
	slices.Sort(claims.Audience)
	for i, a := range claims.Audience {
		if strings.TrimSpace(a) == "" || i > 0 && a == claims.Audience[i-1] {
			return nil
		}
	}
	return claims.Audience
}

func (t *observerTransport) current(ctx context.Context) (http.RoundTripper, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	root, err := openPrivate(t.path)
	if err != nil {
		return nil, ErrObservation
	}
	defer func() { _ = root.Close() }()
	info, err := root.Stat(".")
	if err != nil || !os.SameFile(t.origin, info) {
		return nil, ErrObservation
	}
	token, err := read(root, "observer.token")
	defer clear(token)
	if err != nil || bytesInvalid(token) {
		return nil, ErrObservation
	}
	hash := u.Digest(token)
	if hash == t.last {
		return t.currentRT, nil
	}
	aud := audiences(string(token))
	if t.retired[hash] || len(aud) == 0 || t.last != "" && !slices.Equal(t.audience, aud) {
		return nil, ErrObservation
	}
	candidate := transport.NewBearerAuthRoundTripper(string(token), t.base)
	if !t.authenticate(ctx, candidate) {
		return nil, ErrObservation
	}
	t.retired[t.last] = true
	t.last, t.currentRT, t.audience = hash, candidate, aud
	return candidate, nil
}

func (t *observerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	rt, err := t.current(r.Context())
	if err != nil || r.Header.Get("Authorization") != "" {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, ErrObservation
	}
	return trackResponse(rt, r)
}
