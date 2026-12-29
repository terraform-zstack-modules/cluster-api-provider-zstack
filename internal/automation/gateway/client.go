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

package gateway

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"time"
)

// Ref is a non-bearer nonce scoped by the authenticated site. It may be
// retained for recovery. It never contains a password, session or SDK payload.
type Ref struct {
	Site Site
	ID   string
}

// Journal must durably store Ref before issuance and atomically claim each
// immutable write intent once across replicas and restarts. Finish clears
// only the pending revocation, never the original write tombstone.
type Journal interface {
	Begin(context.Context, Ref, Target) error
	Claim(context.Context, Ref, Target) error
	Finish(context.Context, Ref) error
}

// Dispatch invokes the existing authenticated gateway adapter exactly once.
// Ref must accompany the SDK operation as an audit correlation, not a token.
// Only the gateway can authorize the match and consume it before forwarding.
type Dispatch func(context.Context, Ref, Target) error

type Client struct {
	site    Site
	issuer  *issuer
	journal Journal
	resolve Resolve
}

func New(site Site, authority Service, journal Journal, resolve Resolve) (*Client, error) {
	if !site.valid() || journal == nil || resolve == nil {
		return nil, ErrDenied
	}
	remote, err := connect(authority)
	if err != nil {
		return nil, ErrDenied
	}
	return &Client{site: site, issuer: remote, journal: journal, resolve: resolve}, nil
}

func (a Authorization) canonical() Authorization {
	a.ValidUntil = a.ValidUntil.UTC()
	a.LogValidUntil = a.LogValidUntil.UTC()
	return a
}

func (cl *Client) current(ctx context.Context, initial Authorization) bool {
	latest, err := cl.resolve(ctx, initial.Target)
	return err == nil && ctx.Err() == nil && latest.canonical() == initial && latest.valid(cl.site, initial.Target, time.Now())
}

// With obtains a fresh permission. It never retries a write, including when
// the gateway acknowledged it but the provider lost the platform response.
func (cl *Client) With(ctx context.Context, t Target, dispatch Dispatch) (err error) {
	if cl == nil || !t.valid(cl.site.Scope) || dispatch == nil || ctx.Err() != nil {
		return ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, maxLease)
	defer cancel()
	auth, err := cl.resolve(ctx, t)
	auth = auth.canonical()
	now := time.Now().UTC()
	if err != nil || ctx.Err() != nil || !auth.valid(cl.site, t, now) {
		return ErrDenied
	}
	end := now.Add(maxLease)
	if auth.ValidUntil.Before(end) {
		end = auth.ValidUntil
	}
	if t.Action == CreateVM && auth.LogValidUntil.Before(end) {
		end = auth.LogValidUntil
	}
	ctx, stop := context.WithDeadline(ctx, end)
	defer stop()
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	ref := Ref{Site: cl.site, ID: hex.EncodeToString(nonce[:])}
	if cl.journal.Begin(ctx, ref, t) != nil {
		return ErrDenied
	}
	defer func() {
		if cl.Recover(context.WithoutCancel(ctx), ref) != nil {
			err = ErrRevocation
		}
	}()
	pending := proposal{Authorization: auth, Until: end}
	if cl.issuer.call(ctx, ref, issue, &pending) != nil || !cl.current(ctx, auth) {
		return ErrDenied
	}
	if t.Action != ResolveCatalog && t.Action != ReadOriginal {
		if cl.journal.Claim(ctx, ref, t) != nil {
			return ErrDenied
		}
	}
	if cl.issuer.call(ctx, ref, activate, &pending) != nil {
		return ErrUncertain
	}
	if !cl.current(ctx, auth) || !time.Now().Before(end) {
		return ErrDenied
	}
	if dispatch(ctx, ref, t) != nil || ctx.Err() != nil {
		return ErrUncertain
	}
	return nil
}

// Recover is the sole restart path for an unfinished session. The service
// must tombstone even unknown IDs, fencing a delayed issue/activate request.
func (cl *Client) Recover(ctx context.Context, ref Ref) error {
	if cl == nil || ref.Site != cl.site || !valid(compact, ref.ID) {
		return ErrDenied
	}
	bounded, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if cl.issuer.call(bounded, ref, revoke, nil) != nil || cl.issuer.call(bounded, ref, inspect, nil) != nil ||
		cl.journal.Finish(bounded, ref) != nil {
		return ErrRevocation
	}
	return nil
}
