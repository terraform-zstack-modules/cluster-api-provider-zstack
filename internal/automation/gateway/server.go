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
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"sync"
	"syscall"
	"time"

	strict "sigs.k8s.io/json"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
)

const maxBody = 2 << 20
const eventLog = "events.jsonl"
const abandon = "Abandon"
const exitReadback = "ExitReadback"
const inflight = "platform-session"

// Permit is supplied by an independent, live policy source at the site.
// The caller cannot choose a different payload or refresh an active lease.
type Permit struct {
	MachineInfrastructureUID, PoolUID string
	Authorization
	PayloadSHA256      string
	NetworkID, ImageID string
}

type Authority func(context.Context, Target) (Permit, error)

// Forward must recheck current immediately before a mutation. ErrRevocation
// means platform logout is uncertain and blocks any further dispatch.
type Forward func(ctx context.Context, p Permit, q Command, current func() bool) (Result, error)

type loan struct {
	grant  proposal
	permit Permit
	active bool
}

type Server struct {
	site    Site
	caller  string
	source  Authority
	forward Forward
	mu      sync.Mutex
	loans   map[Ref]loan
	root    *os.Root
	dir     *os.File
}

// OpenServer needs a dedicated durable private directory, never a fresh
// scratch volume after a restart. Pending permissions do not survive restart.
func OpenServer(site Site, caller, directory string, source Authority, forward Forward) (*Server, error) {
	if !site.valid() || !valid(digest, caller) || source == nil || forward == nil {
		return nil, ErrDenied
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, ErrDenied
	}
	dir, err := root.Open(".")
	if err != nil {
		_ = root.Close()
		return nil, ErrDenied
	}
	srv := &Server{site: site, caller: caller, source: source, forward: forward, root: root, dir: dir, loans: map[Ref]loan{}}
	info, err := dir.Stat()
	if err != nil || info.Mode().Perm()&0077 != 0 || syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil || !srv.absent(inflight) {
		srv.Close()
		return nil, ErrRevocation
	}
	return srv, nil
}

func (s *Server) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.dir.Close()
	_ = s.root.Close()
}

func (s *Server) absent(path string) bool {
	_, err := s.root.Lstat(path)
	return errors.Is(err, os.ErrNotExist)
}

// reserve never overwrites prior operation tombstones, even across rotations.
func (s *Server) reserve(path string) bool {
	f, err := s.root.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return false
	}
	err = f.Sync()
	return f.Close() == nil && err == nil && s.dir.Sync() == nil
}

func (s *Server) claim(t Target) bool {
	if t.Action == ResolveCatalog || t.Action == ReadOriginal {
		return true
	}
	if !s.reserve("operation-" + t.OperationID) {
		return false
	}
	return t.Action != CreateVM || s.reserve("vm-"+t.Create.Binding.VMUUID)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost || r.URL.RequestURI() != "/issuer" || r.Header.Get("Content-Type") != "application/json" || !s.peer(r.TLS) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	defer clear(raw)
	if err != nil || len(raw) > maxBody {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var q request
	if bad, e := strict.UnmarshalStrict(raw, &q); e != nil || len(bad) > 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if q.Command != nil {
		defer clear(q.Command.Bootstrap)
	}
	ctx, cancel := context.WithTimeout(r.Context(), maxLease)
	defer cancel()
	result, ok := s.handle(ctx, q)
	// Never log caller-supplied text, credentials, session IDs or payloads.
	log.Printf("gateway requestSHA256=%s accepted=%t", key(q.Nonce), ok)
	if !ok {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}

func (s *Server) peer(state *tls.ConnectionState) bool {
	if state == nil || state.Version != tls.VersionTLS13 || len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
		return false
	}
	leaf := state.PeerCertificates[0]
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return time.Now().Before(leaf.NotAfter) && s.caller == "sha256:"+hex.EncodeToString(sum[:])
}

func (s *Server) handle(ctx context.Context, q request) (response, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.handleLocked(ctx, q)
	// Only the server may emit lifecycle evidence. Keep request completion
	// in the same critical section as revocation and dispatch.
	method := q.Method
	switch method {
	case issue, activate, execute, revoke, inspect:
	default:
		method = "Invalid"
	}
	ok = s.audit(q.Ref, method, ok) && ok
	if !ok && (q.Method == execute || q.Method == activate) {
		// Even malformed or cancelled attempts preclude a later Abandon.
		delete(s.loans, q.Ref)
	}
	return r, ok
}

func (s *Server) handleLocked(ctx context.Context, q request) (response, bool) {
	r := response{Method: q.Method, Nonce: q.Nonce, Version: protocol, Ref: q.Ref, ActiveSessions: new(int)}
	if q.Version != protocol || q.Ref.Site != s.site || !valid(compact, q.Nonce) || !valid(compact, q.Ref.ID) || ctx.Err() != nil || !s.absent(inflight) {
		return r, false
	}
	for ref, l := range s.loans {
		if !time.Now().Before(l.grant.Until) {
			delete(s.loans, ref)
		}
	}
	if q.Method == execute {
		if q.Command == nil || q.Proposal != nil {
			return r, false
		}
		return s.consume(ctx, r, *q.Command)
	}
	if q.Command != nil {
		return r, false
	}
	if q.Method == revoke || q.Method == inspect {
		if q.Proposal != nil {
			return r, false
		}
		r.State = "Revoked"
		return r, s.revoked(q.Ref, q.Method == revoke)
	}
	if q.Proposal == nil {
		return r, false
	}
	grant := *q.Proposal
	p, ok := s.approved(ctx, grant, q.Method == activate)
	if !ok {
		if q.Method == activate {
			delete(s.loans, q.Ref)
		}
		return r, false
	}
	r.ProposalSHA256 = key(grant)
	switch q.Method {
	case issue:
		if !s.reserve(q.Ref.ID) {
			return r, false
		}
		s.loans[q.Ref] = loan{grant: grant, permit: p}
		r.State = "Pending"
	case activate:
		current, found := s.loans[q.Ref]
		if !found || current.active || current.grant != grant || current.permit != p {
			delete(s.loans, q.Ref)
			return r, false
		}
		current.active = true
		s.loans[q.Ref] = current
		r.State = "Active"
		*r.ActiveSessions = 1
	default:
		return r, false
	}
	return r, true
}

// consume removes the loan before validating or forwarding any command.
// Only a live, unconsumed activation and its original durable reservation
// can attest abandonment. Recovery after expiry or restart cannot do so.
func (s *Server) revoked(ref Ref, withdraw bool) bool {
	l, exists := s.loans[ref]
	if withdraw {
		delete(s.loans, ref)
		if !exists && s.absent(ref.ID) && !s.reserve(ref.ID) {
			return false
		}
	} else if exists {
		return false
	}
	info, err := s.root.Lstat(ref.ID)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	return !l.active || s.audit(ref, abandon, true)
}

func (s *Server) approved(ctx context.Context, g proposal, existing bool) (Permit, bool) {
	a := g.Authorization
	if !a.Target.valid(s.site.Scope) {
		return Permit{}, false
	}
	p, err := s.source(ctx, a.Target)
	p.Authorization = p.canonical()
	// Issue must match the live permit exactly. For activation and use,
	// pin the already issued expiry before comparing the complete permit.
	if existing && p.covers(a) {
		p.Authorization = a.canonical()
	}
	now := time.Now()
	return p, err == nil && ctx.Err() == nil && p.Authorization == a.canonical() && a.valid(s.site, a.Target, now) &&
		valid(digest, p.PayloadSHA256) && valid(compact, p.NetworkID) && now.Before(g.Until) && !g.Until.After(now.Add(maxLease)) &&
		!g.Until.After(a.ValidUntil) && (a.Target.Action != CreateVM || !g.Until.After(a.LogValidUntil))
}

func (s *Server) consume(ctx context.Context, r response, q Command) (response, bool) {
	l, ok := s.loans[r.Ref]
	delete(s.loans, r.Ref)
	if !ok || !l.active || !q.valid(s.site) || q.Target != l.permit.Target || q.Digest() != l.permit.PayloadSHA256 {
		return r, false
	}
	if q.Create != nil && (q.Create.NetworkID != l.permit.NetworkID || q.Create.ImageID != l.permit.ImageID) {
		return r, false
	}
	ctx, cancel := context.WithDeadline(ctx, l.grant.Until)
	defer cancel()
	current := func(check context.Context) bool {
		p, validNow := s.approved(check, l.grant, true)
		return validNow && p == l.permit
	}
	if !current(context.WithValue(ctx, beforeDispatch{}, true)) || !s.claim(q.Target) || !s.audit(r.Ref, "Dispatch", true) || !s.reserve(inflight) {
		return r, false
	}
	ctx = identity.WithGatewayExitAudit(ctx, func() bool { return s.audit(r.Ref, exitReadback, true) })
	out, err := s.forward(ctx, l.permit, q, func() bool { return current(ctx) })
	if errors.Is(err, ErrRevocation) || s.root.Remove(inflight) != nil || s.dir.Sync() != nil {
		return r, false
	}
	if err != nil || ctx.Err() != nil {
		return r, false
	}
	r.State = "Consumed"
	r.ProposalSHA256 = key(q)
	r.Result = &out
	return r, true
}

// CAPZ correlation only. Dispatch precedes the operation, and ExitReadback
// records explicit session invalidation. Neither event proves VM creation.
func (s *Server) audit(ref Ref, method string, allowed bool) bool {
	switch method {
	case issue, activate, execute, revoke, inspect, "Dispatch", exitReadback, abandon:
	default:
		method = "Invalid"
	}
	f, err := s.root.OpenFile(eventLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return false
	}
	event := struct {
		At                time.Time
		Method, RefSHA256 string
		Allowed           bool
	}{time.Now().UTC(), method, key(ref), allowed}
	defer func() { _ = f.Close() }()
	err = json.NewEncoder(f).Encode(event)
	return err == nil && f.Sync() == nil
}
