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
	"errors"
	"time"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

// ErrCreateNotDispatched marks a local CreateVM refusal before Begin or
// a loan revoked and closed before any call to Claim. Compare by identity only.
var ErrCreateNotDispatched = errors.New("GatewayCreateNotDispatched")

// ErrPowerNotDispatched is a synchronous refusal of this exact StopVM or
// StartVM before Claim, with no prior claim or unfinished loan. It is never
// a recovery signal for a previous invocation.
var ErrPowerNotDispatched = errors.New("GatewayPowerNotDispatched")

// ErrRemovalNotDispatched proves only that this synchronous tag read or
// removal stopped before Claim and Execute. Never use it as a retry permit.
var ErrRemovalNotDispatched = errors.New("GatewayRemovalNotDispatched")

var errRemovalBeforeClaim = errors.New("gateway removal refused before claim")

var errCreateActivated = errors.New("gateway create refused after activation")

var errPowerBeforeClaim = errors.New("gateway power refused before claim")

func tagCommand(t Target) bool {
	return t.Action == RemoveTag || t.Action == ReadOriginal && t.ReadOf == RemoveTag && t.TaskID == ""
}

func refusal(t Target) error {
	if tagCommand(t) {
		return errRemovalBeforeClaim
	}
	switch t.Action {
	case CreateVM:
		return ErrCreateNotDispatched
	case StopVM, StartVM:
		return errPowerBeforeClaim
	}
	return ErrDenied
}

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
	// Stateless adapter. The one-use controller CAS belongs to ctx, never to the client.
	retire func(context.Context, c.Operation) c.Decision
}

func New(site Site, authority Service, journal Journal, resolve Resolve) (*Client, error) {
	if !site.valid() || journal == nil || resolve == nil {
		return nil, ErrDenied
	}
	remote, err := connect(authority)
	if err != nil {
		return nil, ErrDenied
	}
	return &Client{site: site, issuer: remote, journal: journal, resolve: resolve, retire: vm.ClaimRetirement}, nil
}

func (a Authorization) canonical() Authorization {
	a.ValidUntil = a.ValidUntil.UTC()
	a.LogValidUntil = a.LogValidUntil.UTC()
	return a
}

// covers accepts a routine issuer refresh only within the original loan.
// The caller must still check the original authorization and deadline.
func (a Authorization) covers(original Authorization) bool {
	if a.ValidUntil.Before(original.ValidUntil) {
		return false
	}
	a.ValidUntil = original.ValidUntil
	return a.canonical() == original.canonical()
}

func (cl *Client) current(ctx context.Context, initial Authorization) bool {
	latest, err := cl.resolve(ctx, initial.Target)
	return err == nil && ctx.Err() == nil && latest.covers(initial) && initial.valid(cl.site, initial.Target, time.Now())
}

// With obtains a fresh permission. It never retries a write, including when
// the gateway acknowledged it but the provider lost the platform response.
func (cl *Client) With(ctx context.Context, t Target, dispatch Dispatch) error {
	err := cl.with(ctx, t, dispatch)
	if err == ErrCreateNotDispatched || err == errPowerBeforeClaim || err == errCreateActivated || err == errRemovalBeforeClaim {
		return ErrDenied
	}
	return err
}

func (cl *Client) with(ctx context.Context, t Target, dispatch Dispatch) (err error) {
	if cl == nil || !t.valid(cl.site.Scope) || dispatch == nil || ctx.Err() != nil {
		return ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, maxLease)
	defer cancel()
	ctx, leave, admitted := cl.issuer.service.Coordination.enter(ctx, cl.site, t.Action)
	if !admitted {
		if ctx.Err() == nil {
			return refusal(t)
		}
		return ErrDenied
	}
	defer leave()
	auth, err := cl.resolve(ctx, t)
	// The resolver may withdraw the permit between the caller's last
	// binding check and this authorization. No Ref exists on this path.
	// Never propagate an arbitrary resolver error as a non-dispatch proof.
	if err == ErrDenied && ctx.Err() == nil {
		return refusal(t)
	}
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
	if cl.issuer.call(ctx, ref, issue, &pending) != nil {
		// The reply may be lost, but this invocation never called Activate,
		// Claim or Execute. Recovery must fence even a delayed Issue before
		// Execute can check PowerUnclaimed. No other issuer error proves this.
		return refusal(t)
	}
	if err := cl.beforeClaim(ctx, auth); err != nil {
		return err
	}
	if err := cl.activateLoan(ctx, ref, pending); err != nil {
		return err
	}
	if ctx.Err() != nil || !time.Now().Before(end) {
		return ErrDenied
	}
	if dispatch(ctx, ref, t) != nil || ctx.Err() != nil {
		return ErrUncertain
	}
	return nil
}

// The only ambiguous path before the final Create check is a lost
// activation reply. Preserve its write fence, never issue Execute on it.
func (cl *Client) activateCreate(ctx context.Context, ref Ref, pending proposal) error {
	auth := pending.Authorization
	t := auth.Target
	if cl.issuer.call(ctx, ref, activate, &pending) != nil {
		if cl.journal.Claim(ctx, ref, t) != nil {
			return ErrDenied
		}
		return ErrUncertain
	}
	latest, err := cl.resolve(ctx, t)
	now := time.Now()
	if ctx.Err() != nil || !now.Before(pending.Until) || !auth.valid(cl.site, t, now) {
		return ErrDenied
	}
	if err == ErrDenied {
		return errCreateActivated
	}
	if err != nil || !latest.covers(auth) || cl.journal.Claim(ctx, ref, t) != nil {
		return ErrDenied
	}
	return nil
}

// Activation authorizes one loan, never a platform write. For power
// transitions the last live check can still refuse a stopped machine's
// request. Only claim the operation after that check, before any Execute.
// Lost activation and Claim replies remain ambiguous, never retry signals.
func (cl *Client) activateLoan(ctx context.Context, ref Ref, pending proposal) error {
	auth := pending.Authorization
	t := auth.Target
	if t.Action == CreateVM {
		return cl.activateCreate(ctx, ref, pending)
	}
	if t.Action == RetireVM {
		return cl.activateRetirement(ctx, ref, pending)
	}
	power := t.Action == StopVM || t.Action == StartVM
	if !power && t.Action != ResolveCatalog && t.Action != ReadOriginal {
		if cl.journal.Claim(ctx, ref, t) != nil {
			return ErrDenied
		}
	}
	if cl.issuer.call(ctx, ref, activate, &pending) != nil {
		return ErrUncertain
	}
	if power {
		if err := cl.beforeClaim(ctx, auth); err != nil {
			return err
		}
		if ctx.Err() != nil || !time.Now().Before(pending.Until) || cl.journal.Claim(ctx, ref, t) != nil {
			return ErrDenied
		}
	} else if t.Action == ReadOriginal && tagCommand(t) {
		return cl.beforeClaim(ctx, auth)
	} else if !cl.current(ctx, auth) {
		return ErrDenied
	}
	return nil
}

// The controller claim is a one-way transition. Admission, activation and
// the last permit check must precede it. No further loan may intervene
// between the controller CAS and the durable gateway fence.
func (cl *Client) activateRetirement(ctx context.Context, ref Ref, pending proposal) error {
	auth := pending.Authorization
	t := auth.Target
	if cl.issuer.call(ctx, ref, activate, &pending) != nil {
		// Preserve the existing anti-replay fence on an ambiguous reply.
		if cl.journal.Claim(ctx, ref, t) != nil {
			return ErrDenied
		}
		return ErrUncertain
	}
	if cl.retire == nil || !cl.current(ctx, auth) || !time.Now().Before(pending.Until) {
		return ErrDenied
	}
	if cl.retire(ctx, vm.RetireOperation(t.Create)) != c.Allowed {
		return ErrUncertain
	}
	if ctx.Err() != nil || !time.Now().Before(pending.Until) || cl.journal.Claim(ctx, ref, t) != nil {
		return ErrUncertain
	}
	return nil
}

func (cl *Client) beforeClaim(ctx context.Context, auth Authorization) error {
	t := auth.Target
	latest, err := cl.resolve(ctx, t)
	now := time.Now()
	if err == nil && ctx.Err() == nil && latest.covers(auth) && auth.valid(cl.site, t, now) {
		return nil
	}
	if t.Action == CreateVM || err == ErrDenied && ctx.Err() == nil && auth.valid(cl.site, t, now) {
		return refusal(t)
	}
	if (t.Action == StopVM || t.Action == StartVM) && auth.powerWindowClosed(ctx, latest, now, err) {
		return errPowerBeforeClaim
	}
	return ErrDenied
}

// The original grant was valid before Issue. A shortened or expired
// window stops this invocation before Claim. Never accept a change of
// authority as a deadline change, or use a renewal to extend this loan.
func (a Authorization) powerWindowClosed(ctx context.Context, latest Authorization, now time.Time, err error) bool {
	expired := !now.Before(a.ValidUntil)
	if cause := ctx.Err(); cause != nil && (cause != context.DeadlineExceeded || !expired) {
		return false
	}
	if err != nil {
		return err == ErrDenied && expired
	}
	if latest.ValidUntil.IsZero() || !expired && !latest.ValidUntil.Before(a.ValidUntil) {
		return false
	}
	latest.ValidUntil = a.ValidUntil
	return latest.canonical() == a.canonical()
}

// Recover is the sole restart path for an unfinished session. The service
// must tombstone even unknown IDs, fencing a delayed issue/activate request.
func (cl *Client) Recover(ctx context.Context, ref Ref) error {
	if cl == nil || ref.Site != cl.site || !valid(compact, ref.ID) {
		return ErrDenied
	}
	bounded, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	// Only these two steps are idempotent, even if a reply was lost after
	// the tombstone was written. Never repeat a confirmed step or extend
	// the original cleanup deadline. Finish still requires both proofs.
	for _, method := range []string{revoke, inspect} {
		for attempt := 1; cl.issuer.call(bounded, ref, method, nil) != nil; attempt++ {
			if attempt >= 3 {
				return ErrRevocation
			}
			select {
			case <-bounded.Done():
				return ErrRevocation
			case <-time.After(time.Duration(attempt) * 100 * time.Millisecond):
			}
		}
	}
	if bounded.Err() != nil || cl.journal.Finish(bounded, ref) != nil {
		return ErrRevocation
	}
	return nil
}
