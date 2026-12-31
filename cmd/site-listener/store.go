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

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"syscall"
	"time"

	strict "sigs.k8s.io/json"

	auto "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/frontend"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	lb "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/loadbalancer"
)

const (
	stateFile  = "listener.json"
	stateLimit = 8 << 20
	inputLimit = 1 << 20
)

var (
	errRejected = errors.New("listener input rejected")
	hexDigest   = regexp.MustCompile("^[a-f0-9]{64}$")
)

type site struct {
	Control                          string
	Target                           cloud.Target
	Network                          cloud.EndpointNetwork
	Binding                          lease.Binding
	AccountUUID, ReservationRevision string
}

func (s site) valid() bool {
	ep, err := netip.ParseAddrPort(s.Control)
	ip, e := netip.ParseAddr(s.Target.Address)
	return err == nil && ep.Addr().Is4() && !ep.Addr().IsUnspecified() && ep.Port() > 0 &&
		e == nil && ip.Is4() && ip.IsGlobalUnicast() && s.Target.Port == 6443 && s.Control != s.Target.Address+port &&
		s.Binding.RequestUID != "" && s.Binding.InfrastructureUID != "" && s.Binding.ClusterUID != "" &&
		string(s.Binding.ClusterUID) == s.Target.Key.ClusterUID && s.AccountUUID != "" && s.ReservationRevision != ""
}

type policy struct {
	ClientSHA256 string
	Delegation   auto.Delegation
}

func (s site) approves(p policy) bool {
	d := p.Delegation
	plan := d.Grant.Plan
	return hexDigest.MatchString(p.ClientSHA256) && s.Binding == d.Binding && s.AccountUUID == d.AccountUUID &&
		s.ReservationRevision == d.ReservationRevision &&
		(!d.Retiring || plan.New == (cloud.Member{})) && d.Grant.ValidateDelegation(s.Target, s.Network) == c.NoFailure
}

type entry struct {
	Policy                 policy
	Active, Added, Removed bool
	Superseded             bool
}

func (e entry) replacing() bool {
	return !e.Superseded && e.Added && !e.Removed && e.Policy.Delegation.Grant.Plan.Old != (cloud.Member{})
}

type state struct {
	Site      site
	Fenced    bool `json:",omitempty"`
	Revision  string
	Members   []cloud.Member
	Grants    map[string]entry
	canCommit func() bool
}

// Grant IDs are tombstoned, including unused grants. Revocation cannot
// resurrect old credentials or erase a replacement that is still in flight.
func (s *state) replace(grants []policy) error {
	if s.Fenced || grants == nil {
		return errRejected
	}
	next := make(map[string]entry, len(s.Grants))
	for id, e := range s.Grants {
		e.Active = false
		next[id] = e
	}
	for _, p := range grants {
		if !s.Site.approves(p) {
			return errRejected
		}
		id := p.Delegation.Grant.GrantID
		e, exists := s.Grants[id]
		if next[id].Active || exists && (!e.Active || e.Policy != p) {
			return errRejected
		}
		e.Policy = p
		e.Active = true
		next[id] = e
	}
	// Only an explicit, fresh site authorization for the identical plan
	// can resume a revoked replacement. Never reuse its former grant ID.
	for oldID, old := range s.Grants {
		if !old.replacing() || next[oldID].Active {
			continue
		}
		var successor string
		for _, p := range grants {
			id := p.Delegation.Grant.GrantID
			if _, exists := s.Grants[id]; exists {
				continue
			}
			original := old.Policy.Delegation
			original.Grant.GrantID = id
			original.Grant.ValidUntil = p.Delegation.Grant.ValidUntil
			if original != p.Delegation {
				continue
			}
			if successor != "" {
				return errRejected
			}
			successor = id
		}
		if successor != "" {
			replacement := next[successor]
			replacement.Added = true
			next[successor] = replacement
			old.Active = false
			old.Superseded = true
			next[oldID] = old
			s.Revision = rand.Text()
		}
	}
	s.Grants = next
	s.canCommit = func() bool {
		for _, p := range grants {
			if !time.Now().Before(p.Delegation.Grant.ValidUntil) {
				return false
			}
		}
		return true
	}
	return nil
}

func decode(data []byte, out any) error {
	if unknown, err := strict.UnmarshalStrict(data, out); err != nil || len(unknown) > 0 {
		return errRejected
	}
	return nil
}

func digest(raw []byte) string { return fmt.Sprintf("%x", sha256.Sum256(raw)) }

func read(r io.Reader, max int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil || int64(len(data)) > max {
		return nil, errRejected
	}
	return data, nil
}

func private(path string, max int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return nil, errRejected
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errRejected
	}
	defer func() { _ = f.Close() }()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) {
		return nil, errRejected
	}
	return read(f, max)
}

// Every process locks the directory, not the inode replaced by rename.
// An interrupted write leaves either the old or new complete snapshot.
// No operation infers an empty listener from a missing or damaged file.
type directory string

func (d directory) transaction(init bool, fn func(*state) (bool, error)) error {
	path := string(d)
	info, err := os.Lstat(path)
	if err != nil || !filepath.IsAbs(path) || !info.IsDir() || info.Mode().Perm() != 0700 {
		return errRejected
	}
	dir, err := os.Open(path)
	if err != nil {
		return errRejected
	}
	defer func() { _ = dir.Close() }()
	if syscall.Flock(int(dir.Fd()), syscall.LOCK_EX) != nil {
		return errRejected
	}
	file := filepath.Join(path, stateFile)
	var s state
	if init {
		if _, err = os.Lstat(file); !os.IsNotExist(err) {
			return errRejected
		}
	} else {
		raw, err := private(file, stateLimit)
		payload, sum, ok := bytes.Cut(raw, []byte("\n"))
		if err != nil || !ok || digest(payload) != string(sum) || decode(payload, &s) != nil || !s.Site.valid() ||
			s.Members == nil || s.Revision == "" || s.Grants == nil {
			return errRejected
		}
	}
	write, err := fn(&s)
	if err != nil || !write {
		return err
	}
	return persist(dir, file, s)
}

func persist(dir *os.File, path string, s state) error {
	payload, err := json.Marshal(s)
	if err != nil || len(payload)+65 > stateLimit {
		return errRejected
	}
	data := append(payload, ("\n" + digest(payload))...)
	f, err := os.CreateTemp(dir.Name(), ".pending-")
	if err != nil {
		return errRejected
	}
	defer func() { _ = os.Remove(f.Name()) }()
	_, err = f.Write(data)
	if err != nil || f.Sync() != nil {
		_ = f.Close()
		return errRejected
	}
	if f.Close() != nil || (s.canCommit != nil && !s.canCommit()) ||
		os.Rename(f.Name(), path) != nil || dir.Sync() != nil {
		return errRejected
	}
	return nil
}

// tx is valid only within directory.transaction. Delegate the single-member
// edit, revision precondition and plan identity checks to the common client.
type tx struct {
	s      *state
	policy policy
}

func (t tx) Read(ctx context.Context, target cloud.Target, id string) (lb.Record, c.Reason) {
	e := t.s.Grants[id]
	if ctx.Err() != nil || !e.Active || e.Policy != t.policy ||
		target != t.s.Site.Target || !t.s.Site.approves(e.Policy) {
		return lb.Record{}, c.PermissionDenied
	}
	snap := cloud.Snapshot{Target: target, GrantID: id, Revision: t.s.Revision, Members: slices.Clone(t.s.Members),
		Exclusive: true, PassThrough: true, DelegateMembers: true}
	return lb.Record{Grant: e.Policy.Delegation.Grant, Snapshot: snap, Added: e.Added, Removed: e.Removed}, c.NoFailure
}

func (t tx) Update(ctx context.Context, target cloud.Target, id string, edit func(*lb.Record) c.Reason) c.Reason {
	r, reason := t.Read(ctx, target, id)
	if reason != c.NoFailure {
		return reason
	}
	p := r.Grant.Plan
	for key, e := range t.s.Grants {
		q := e.Policy.Delegation.Grant.Plan
		if key == id || !e.replacing() {
			continue
		}
		if q.Old == p.Old || q.New == p.Old || p.New != (cloud.Member{}) && p.Old != (cloud.Member{}) {
			return c.Conflict
		}
	}
	if reason = edit(&r); reason != c.NoFailure {
		return reason
	}
	if r.Removed && p.New != (cloud.Member{}) && !r.Added {
		return c.Conflict
	}
	if ctx.Err() != nil || !time.Now().Before(r.Grant.ValidUntil) {
		return c.PermissionDenied
	}
	e := t.s.Grants[id]
	e.Added, e.Removed = r.Added, r.Removed
	t.s.Grants[id] = e
	t.s.Members = r.Snapshot.Members
	t.s.Revision = rand.Text()
	t.s.canCommit = func() bool { return ctx.Err() == nil && time.Now().Before(r.Grant.ValidUntil) }
	return c.NoFailure
}

func (d directory) inspect(pin site) (state, error) {
	var result state
	err := d.transaction(false, func(s *state) (bool, error) {
		if pin.Control != "" && !reflect.DeepEqual(s.Site, pin) {
			return false, errRejected
		}
		result = *s
		return false, nil
	})
	return result, err
}

// Local inspection intentionally cannot issue a lease observation. An empty
// table says nothing about other publishers, account ownership or fencing.
type summary struct {
	Revision         string
	Members, Enabled int
	Replacing        bool
}

func (s state) summary() summary {
	out := summary{Revision: s.Revision, Members: len(s.Members)}
	for _, e := range s.Grants {
		if e.Active {
			out.Enabled++
		}
		if e.replacing() {
			out.Replacing = true
		}
	}
	return out
}
