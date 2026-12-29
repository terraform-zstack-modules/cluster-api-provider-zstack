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

// Package attestation joins independent management-side observations. It
// cannot grant maintenance, remove a tag or authorize retirement.
package attestation

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/types"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

var (
	ErrBinding  = errors.New("GuestBindingMismatch")
	ErrGrant    = errors.New("ObservationGrantUnavailable")
	ErrHost     = errors.New("TrustedHostUnavailable")
	ErrPlatform = errors.New("PlatformReadbackUnknown")
	ErrGuest    = errors.New("GuestReadbackUnknown")
	ErrReplay   = errors.New("GuestChallengeMismatch")
	ErrBusy     = errors.New("ObservationInProgress")
	id          = regexp.MustCompile("^[0-9a-f]{32}$")
)

// Subject is read from protected management state. BootID must be pinned
// independently of the response. NodeUID is optional before registration.
type Subject struct {
	Delivery                 vm.Delivery
	MachineInfrastructureUID types.UID
	Account, TagUUID         string
	NodeUID                  types.UID
	BootID                   string
}

func (s Subject) valid() bool {
	d := s.Delivery
	b := d.Create.Binding
	for _, value := range []string{b.VMUUID, d.Create.ID, d.NetworkID, d.ImageID, s.Account, s.TagUUID} {
		if !id.MatchString(value) || strings.Trim(value, "0") == "" {
			return false
		}
	}
	return d.Version.Valid() &&
		s.TagUUID != b.VMUUID && s.TagUUID != d.Create.ID && s.MachineInfrastructureUID != "" && wire.ValidBoot(s.BootID)
}

// Grant authorizes only a single subject read. SessionID is the authenticated
// host attachment generation. Migration or reattachment must change it.
type Grant struct {
	// Scope comes from the issuer's authenticated platform session. The
	// operation and receipt come from the same protected completion record.
	Scope                          c.Scope
	Operation                      c.Operation
	Receipt                        c.Receipt
	Subject                        Subject
	Principal, Revision, SessionID string
	ValidUntil                     time.Time
}

// Witness metadata comes exclusively from the authenticated host transport.
// Only Response is read from the guest.
type Witness struct {
	Subject              Subject
	Principal, SessionID string
	ValidUntil           time.Time
	Response             []byte
}

// Readback requires full scoped read access, including after tag removal.
type Readback struct {
	// Independent session scope and unfiltered LookupVM result.
	Scope      c.Scope
	Instances  []c.Instance
	Subject    Subject
	Platform   vm.CopyState
	ObservedAt time.Time
}

// Evidence records copy states, never the value of either copy. Even two
// unreadable copies do not attest a maintenance window or a stop/start.
type Evidence struct {
	Subject                Subject
	Outcome                string
	Platform, Guest        vm.CopyState
	ObservedAt, ValidUntil time.Time
}

// Verifier is shared by all observation workers for one site. Principal pins
// are administrator configuration. The adapters must authenticate the peers
// and resolve identity from independent sources, never from guest fields.
type Verifier struct {
	Authorizer, Observer string
	Authorize            func(context.Context, Subject) (Grant, error)
	Observe              func(context.Context, Subject, wire.Challenge) (Witness, error)
	Inspect              func(context.Context, Subject) (Readback, error)

	now    func() time.Time
	active sync.Map
}

func (v *Verifier) clock() time.Time {
	if v.now != nil {
		return v.now()
	}
	return time.Now().UTC()
}

func canonical(value string) bool { return value != "" && strings.TrimSpace(value) == value }

// Collect has no API for accepting a submitted proof. A nonce exists for one
// synchronous exchange only and cannot be restored after a process restart.
func (v *Verifier) Collect(ctx context.Context, s Subject) (Evidence, error) {
	if !s.valid() {
		return Evidence{}, ErrBinding
	}
	if v.Authorize == nil || !canonical(v.Authorizer) {
		return Evidence{}, ErrGrant
	}
	if v.Observe == nil || !canonical(v.Observer) || strings.EqualFold(v.Observer, v.Authorizer) {
		return Evidence{}, ErrHost
	}
	if v.Inspect == nil {
		return Evidence{}, ErrPlatform
	}
	key := s.Delivery.Create.Binding.VMUUID
	if _, busy := v.active.LoadOrStore(key, struct{}{}); busy {
		return Evidence{}, ErrBusy
	}
	defer v.active.Delete(key)

	g, err := v.Authorize(ctx, s)
	if err != nil || g.Principal != v.Authorizer || !canonical(g.Revision) || ctx.Err() != nil {
		return Evidence{}, ErrGrant
	}
	if g.Subject != s || g.Operation != s.Delivery.Create || g.Operation.Check(g.Scope, c.Create) != c.NoFailure ||
		g.Receipt.Outcome() != c.Completed {
		return Evidence{}, ErrBinding
	}
	if !canonical(g.SessionID) {
		return Evidence{}, ErrHost
	}
	now := v.clock()
	if !now.Before(g.ValidUntil) {
		return Evidence{}, wire.ErrTime
	}
	deadline := now.Add(wire.MaxAge)
	if g.ValidUntil.Before(deadline) {
		deadline = g.ValidUntil
	}
	var nonce [32]byte
	_, _ = rand.Read(nonce[:])
	challenge := wire.Challenge{Version: wire.Version, Nonce: hex.EncodeToString(nonce[:]), IssuedAt: now, ValidUntil: deadline}

	bounded, cancel := context.WithTimeout(ctx, deadline.Sub(now))
	defer cancel()
	result, err := v.observe(bounded, s, g, challenge)
	if err != nil {
		return Evidence{}, err
	}
	return v.confirm(bounded, s, g, result)
}

type witness struct {
	received, deadline time.Time
	response           wire.Response
}

func (v *Verifier) observe(ctx context.Context, s Subject, g Grant, challenge wire.Challenge) (witness, error) {
	w, err := v.Observe(ctx, s, challenge)
	if err != nil || w.Principal != v.Observer || w.SessionID != g.SessionID || ctx.Err() != nil {
		return witness{}, ErrHost
	}
	if w.Subject != s {
		return witness{}, ErrBinding
	}
	deadline := challenge.ValidUntil
	if w.ValidUntil.Before(deadline) {
		deadline = w.ValidUntil
	}
	received := v.clock()
	if !received.Before(deadline) {
		return witness{}, wire.ErrTime
	}
	r, err := wire.ParseResponse(w.Response)
	if err != nil {
		return witness{}, err
	}
	if r.Nonce != challenge.Nonce {
		return witness{}, ErrReplay
	}
	if r.ObservedAt.Before(challenge.IssuedAt) || r.ObservedAt.After(received) {
		return witness{}, wire.ErrTime
	}
	if r.BootID != s.BootID || (r.Outcome == wire.Consumed && s.NodeUID == "") {
		return witness{}, ErrBinding
	}
	if r.OriginalChannel == wire.Unknown {
		return witness{}, ErrGuest
	}

	return witness{received, deadline, r}, nil
}

func (v *Verifier) confirm(ctx context.Context, s Subject, g Grant, result witness) (Evidence, error) {
	p, err := v.Inspect(ctx, s)
	if err != nil || (p.Platform != vm.CopyReadable && p.Platform != vm.CopyUnreadable) {
		return Evidence{}, ErrPlatform
	}
	if p.Subject != s || s.Delivery.Create.Check(p.Scope, c.Create) != c.NoFailure || len(p.Instances) != 1 {
		return Evidence{}, ErrBinding
	}
	instance := p.Instances[0]
	if !instance.Protected || !instance.Running || instance.State != c.Present || instance.Binding != s.Delivery.Create.Binding {
		return Evidence{}, ErrBinding
	}
	inspected := v.clock()
	if p.ObservedAt.Before(result.received) || p.ObservedAt.After(inspected) {
		return Evidence{}, wire.ErrTime
	}
	current, err := v.Authorize(ctx, s)
	if err != nil || current != g || ctx.Err() != nil {
		return Evidence{}, ErrGrant
	}
	if end := v.clock(); end.Before(inspected) || !end.Before(result.deadline) {
		return Evidence{}, wire.ErrTime
	}
	r := result.response
	guest := vm.CopyReadable
	if r.OriginalChannel == wire.Absent {
		guest = vm.CopyUnreadable
	}
	return Evidence{Subject: s, Outcome: r.Outcome, Platform: p.Platform, Guest: guest,
		ObservedAt: r.ObservedAt, ValidUntil: result.deadline}, nil
}
