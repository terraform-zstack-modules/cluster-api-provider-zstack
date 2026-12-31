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
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"

	"net/url"
	"slices"
	"time"

	strict "sigs.k8s.io/json"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

// Request and Reply describe the site adapter contract. A nil Change is
// an authoritative read. The server derives authority from the client
// certificate and its own live registration, never from the echoed fields.
type Request struct {
	Nonce    string
	Expected Delegation
	Change   *cloud.Change
}

type Reply struct {
	Nonce          string
	Current        Delegation
	Snapshot       cloud.Snapshot
	Added, Removed *bool
}

func (s session) resolve(ctx context.Context, t cloud.Target) (cloud.Grant, c.Reason) {
	if _, r := s.Read(ctx, t); r != c.NoFailure {
		return cloud.Grant{}, r
	}
	return s.pin.Grant, c.NoFailure
}

func (s session) Read(ctx context.Context, t cloud.Target) (cloud.Snapshot, c.Reason) {
	if t != s.pin.Grant.Target {
		return cloud.Snapshot{}, c.ScopeMismatch
	}
	return s.exchange(ctx, nil)
}

func (s session) Apply(ctx context.Context, x cloud.Change) c.Reason {
	g := s.pin.Grant
	expected := g.Plan.Old
	if x.Add {
		expected = g.Plan.New
	}
	if x.Target != g.Target || x.GrantID != g.GrantID || x.PlanID != g.Plan.ID || x.Revision == "" || x.Member != expected || expected == (cloud.Member{}) {
		return c.PermissionDenied
	}
	_, r := s.exchange(ctx, &x)
	return r
}

func (s session) exchange(ctx context.Context, x *cloud.Change) (cloud.Snapshot, c.Reason) {
	var empty cloud.Snapshot
	u, err := url.Parse(s.Origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || s.Origin != "https://"+u.Host || !s.Listener.Valid() || !s.authorized(ctx) {
		return empty, c.PermissionDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	q := Request{Nonce: rand.Text(), Expected: s.pin, Change: x}
	data, err := json.Marshal(q)
	if err != nil {
		return empty, c.InvalidRequest
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.Origin+"/capz/v1/members", bytes.NewReader(data))
	if err != nil {
		return empty, c.InvalidRequest
	}
	req.Header.Set("Content-Type", "application/json")
	tr := &http.Transport{DisableCompression: true, DisableKeepAlives: true, DialTLSContext: func(_ context.Context, network, address string) (net.Conn, error) {
		raw, err := (&net.Dialer{}).DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return s.Listener.Handshake(ctx, raw, u.Hostname(), tls.VersionTLS13)
	}}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return empty, c.TransportFailure
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusForbidden, http.StatusUnauthorized:
		return empty, c.PermissionDenied
	case http.StatusConflict:
		return empty, c.Conflict
	case http.StatusOK:
	default:
		return empty, c.InvalidResponse
	}
	const limit = 1 << 20
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(b) > limit {
		return empty, c.InvalidResponse
	}
	var out Reply
	if unknown, err := strict.UnmarshalStrict(b, &out); err != nil || len(unknown) > 0 || out.Nonce != q.Nonce {
		return empty, c.InvalidResponse
	}
	if r := out.check(q); r != c.NoFailure {
		return empty, r
	}
	if ctx.Err() != nil {
		return empty, c.Timeout
	}
	return out.Snapshot, c.NoFailure
}

func (out Reply) check(q Request) c.Reason {
	d := q.Expected
	d.Grant.ValidUntil = d.Grant.ValidUntil.UTC()
	out.Current.Grant.ValidUntil = out.Current.Grant.ValidUntil.UTC()
	g, s := d.Grant, out.Snapshot
	if out.Current != d || s.Target != g.Target || s.GrantID != g.GrantID {
		return c.ScopeMismatch
	}
	if !time.Now().Before(g.ValidUntil) || !s.DelegateMembers || !s.Exclusive || !s.PassThrough {
		return c.PermissionDenied
	}
	if s.Revision == "" || s.Members == nil || out.Added == nil || out.Removed == nil {
		return c.InvalidResponse
	}
	// A matching address alone cannot establish which plan changed membership.
	p := g.Plan
	added := p.New != (cloud.Member{}) && slices.Contains(s.Members, p.New)
	removed := p.Old != (cloud.Member{}) && !slices.Contains(s.Members, p.Old)
	if *out.Added != added || *out.Removed != removed || removed && p.New != (cloud.Member{}) && !added {
		return c.Conflict
	}
	if x := q.Change; x != nil && (x.Revision == s.Revision || x.Add && !added || !x.Add && !removed) {
		return c.InvalidResponse
	}
	return c.NoFailure
}
