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

package identity

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

// Only these fixed errors cross the identity boundary. SDK errors and Secret
// lookup errors may include credentials, signed URLs or other tenants' data.
var (
	ErrAccessDenied       = errors.New("AccessDenied")
	ErrBindingImmutable   = errors.New("BindingImmutable")
	ErrTargetDenied       = errors.New("TargetDenied")
	ErrVersionUnverified  = errors.New("VersionUnverified")
	ErrSecretUnavailable  = errors.New("SecretUnavailable")
	ErrTLSUntrusted       = errors.New("TLSUntrusted")
	ErrCredentialExpired  = errors.New("CredentialExpired")
	ErrLoginFailed        = errors.New("LoginFailed")
	ErrProjectMismatch    = errors.New("ProjectMismatch")
	ErrPermissionDenied   = errors.New("PermissionDenied")
	ErrPermissionUnknown  = errors.New("PermissionUnknown")
	ErrNetworkUnknown     = errors.New("NetworkUnknown")
	ErrNetworkUnsupported = errors.New("NetworkUnsupported")
	ErrBootstrapBlocked   = errors.New("BootstrapBlocked")
	ErrRevocationPending  = errors.New("RevocationPending")
	ErrConnectionChanged  = errors.New("ConnectionChanged")
	ErrTimeout            = errors.New("SessionTimeout")
)

// Session owns a single login. Capabilities must report the authenticated scope
// and fresh platform evidence, not echo the requested project. Revoke must be
// idempotent and confirm server-side logout before reporting success.
type Session interface {
	contracts.Compute
	Revoke(context.Context) error
}

// Open authenticates via the supplied restricted client. A non-nil session on
// error is quarantined for revocation. Never use a global SDK login or transport.
type Open func(context.Context, Registration, *http.Client, Credentials) (Session, error)

type sessionKey struct {
	tenant string
	scope  contracts.Scope
}

type slot struct {
	lock     chan struct{}
	reg      Registration
	versions versions
	session  Session
	http     *http.Client
	pending  bool
}

// Pool serializes credential resolution, rotation and dispatch for each stable
// identity. Revisions are opaque equality tokens. Never sort resource versions
// or reuse a snapshot read before acquiring the per-identity lock.
type Pool struct {
	route     Route
	shutdown  func(context.Context) error
	preflight func(context.Context, contracts.Compute) error
	closed    atomic.Bool
	reader    client.Reader
	authorize Authorize
	open      Open
	timeout   time.Duration
	slots     sync.Map // sessionKey -> *slot
}

// NewPool requires an uncached reader (manager.GetAPIReader) so delayed Secret
// events cannot reinstall an old credential. Timeout bounds one entire dispatch.
func NewPool(reader client.Reader, authorize Authorize, open Open, timeout time.Duration) (*Pool, error) {
	if reader == nil || authorize == nil || open == nil || timeout <= 0 {
		return nil, errors.New("invalid session pool configuration")
	}
	return &Pool{reader: reader, authorize: authorize, open: open, timeout: timeout}, nil
}

// NewCheckedPool adds a read-only preflight within every session loan. The
// registration and both Secret revisions are confirmed again after the check.
func NewCheckedPool(reader client.Reader, authorize Authorize, open Open, timeout time.Duration,
	check func(context.Context, contracts.Compute) error) (*Pool, error) {
	if check == nil {
		return nil, ErrAccessDenied
	}
	pool, err := NewPool(reader, authorize, open, timeout)
	if err != nil {
		return nil, err
	}
	pool.preflight = check
	return pool, nil
}

// Route lends an already isolated compute projection. It never receives a
// Secret reader, a login or a fallback to direct platform access.
type Route func(context.Context, Request, func(context.Context, contracts.Compute)) error

// NewRoutedPool shares identity locking, authorization and shutdown fencing
// with direct loans. The route owns any subsidiary pools.
func NewRoutedPool(authorize Authorize, route Route, shutdown func(context.Context) error, timeout time.Duration) (*Pool, error) {
	if authorize == nil || route == nil || timeout <= 0 {
		return nil, ErrAccessDenied
	}
	return &Pool{authorize: authorize, route: route, shutdown: shutdown, timeout: timeout}, nil
}

// WithSession lends a client for a single synchronous operation. The callback
// must use the provided context and must not retain the client. Capture the
// operation receipt separately so SDK errors cannot escape via this method.
func (p *Pool) WithSession(ctx context.Context, req Request, dispatch func(context.Context, contracts.Compute)) error {
	if p.closed.Load() {
		return ErrAccessDenied
	}
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	reg, err := p.authorize.resolve(ctx, req)
	if err != nil {
		return err
	}
	key := sessionKey{reg.Tenant, reg.Scope}
	v, _ := p.slots.LoadOrStore(key, &slot{lock: make(chan struct{}, 1)})
	s := v.(*slot)
	select {
	case s.lock <- struct{}{}:
		defer func() { <-s.lock }()
	case <-ctx.Done():
		return ErrTimeout
	}
	if ctx.Err() != nil {
		return ErrTimeout
	}
	if p.closed.Load() {
		return ErrAccessDenied
	}
	// Authorization may have changed while this caller waited.
	if err = p.confirm(ctx, req, reg); err != nil {
		return err
	}
	if p.route != nil {
		return p.route(ctx, req, dispatch)
	}
	m, err := readMaterial(ctx, p.reader, reg)
	if err != nil {
		return s.disable(ctx, err)
	}
	defer clear(m.credentials.data)
	if err = p.prepare(ctx, s, reg, m); err != nil {
		return err
	}
	caps, reason := s.session.Capabilities(ctx, reg.Scope, req.NetworkID)
	if err = validate(caps, reason, reg.Scope, req.NetworkID); err != nil {
		return s.disable(ctx, err)
	}
	if p.preflight != nil {
		if err = p.preflight(ctx, s.session); err != nil {
			return s.disable(ctx, ErrNetworkUnsupported)
		}
	}
	if err = p.confirm(ctx, req, reg); err != nil {
		return s.disable(ctx, err)
	}
	current, err := readMaterial(ctx, p.reader, reg)
	if err != nil {
		return s.disable(ctx, err)
	}
	clear(current.credentials.data)
	if current.versions != s.versions {
		return s.disable(ctx, ErrConnectionChanged)
	}
	if ctx.Err() != nil {
		return ErrTimeout
	}
	if dispatch != nil {
		dispatch(ctx, s.session)
	}
	return nil
}

func (p *Pool) confirm(ctx context.Context, req Request, reg Registration) error {
	current, err := p.authorize.resolve(ctx, req)
	if err != nil {
		return err
	}
	if current != reg {
		return ErrConnectionChanged
	}
	return nil
}

func (p *Pool) prepare(ctx context.Context, s *slot, reg Registration, m material) error {
	// Remember the original endpoint even after successful revocation. A
	// registration cannot be silently redirected by retrying the same update.
	if s.reg.Endpoint != "" && s.reg.Endpoint != reg.Endpoint {
		return s.disable(ctx, ErrBindingImmutable)
	}
	if s.session != nil {
		if !s.pending && s.reg == reg && s.versions == m.versions {
			return nil
		}
		if err := s.disable(ctx, nil); err != nil {
			return err
		}
	}
	hc, err := reg.NewHTTPClient(m.ca, p.timeout)
	if err != nil {
		return err
	}
	s.reg, s.versions, s.http = reg, m.versions, hc
	s.session, err = p.open(ctx, reg, hc, m.credentials)
	if err != nil || s.session == nil {
		return s.disable(ctx, loginFailure(err))
	}
	return nil
}

// disable makes the old client unusable before calling the platform. Failed
// revocations remain quarantined and must be retried before another login.
func (s *slot) disable(ctx context.Context, cause error) error {
	s.pending = true
	if s.http != nil {
		defer s.http.CloseIdleConnections()
	}
	if s.session != nil && s.session.Revoke(ctx) != nil {
		return ErrRevocationPending
	}
	s.session, s.http, s.pending = nil, nil, false
	return cause
}

func validate(c contracts.Capabilities, reason contracts.Reason, scope contracts.Scope, network string) error {
	switch reason {
	case contracts.NoFailure:
	case contracts.CredentialExpired:
		return ErrCredentialExpired
	case contracts.PermissionDenied:
		return ErrPermissionDenied
	case contracts.ScopeMismatch:
		return ErrProjectMismatch
	default:
		return ErrPermissionUnknown
	}
	if c.Scope != scope {
		return ErrProjectMismatch
	}
	for _, grant := range [...]contracts.Permission{contracts.ScopeRead, contracts.CatalogUse, contracts.BootstrapDeliver,
		contracts.VMCreate, contracts.OperationRead, contracts.VMRetire} {
		switch c.Permissions[grant] {
		case contracts.Allowed:
		case contracts.Denied:
			return ErrPermissionDenied
		default:
			return ErrPermissionUnknown
		}
	}
	if c.Network == contracts.Denied {
		return ErrNetworkUnsupported
	}
	if c.Network != contracts.Allowed || c.NetworkID != network {
		return ErrNetworkUnknown
	}
	if c.BootstrapDelivery != contracts.Allowed || c.MaxBootstrapBytes <= 0 {
		return ErrBootstrapBlocked
	}
	return nil
}

// Close fences new checkouts, waits for each in-flight dispatch and revokes
// the associated login. A failed close may be retried on this closed pool.
func (p *Pool) Close(ctx context.Context) error {
	p.closed.Store(true)
	var result error
	p.slots.Range(func(_, value any) bool {
		s := value.(*slot)
		select {
		case s.lock <- struct{}{}:
			if err := s.disable(ctx, nil); err != nil {
				result = err
			}
			<-s.lock
		case <-ctx.Done():
			result = ErrRevocationPending
			return false
		}
		return true
	})
	if p.shutdown != nil && p.shutdown(ctx) != nil {
		return ErrRevocationPending
	}
	return result
}
