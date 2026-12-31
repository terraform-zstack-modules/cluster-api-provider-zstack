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
	"crypto/rand"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/endpoint"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
)

// The file is mounted read-only by the site. No command sent by the
// controller may initialize a listener, authorize a plan or choose its pins.
type projectionSource struct {
	File, Control, Address, AccountUUID, FrontendID, ListenerID string
}

func (src projectionSource) read() (site, policy, error) {
	f, e := os.Open(src.File)
	if e != nil {
		return site{}, policy{}, errRejected
	}
	defer func() { _ = f.Close() }()
	stat, e := f.Stat()
	if e != nil || !stat.Mode().IsRegular() || stat.Mode().Perm()&0222 != 0 {
		return site{}, policy{}, errRejected
	}
	data, e := read(f, inputLimit)
	var entries []endpoint.Projection
	if e != nil || decode(data, &entries) != nil {
		return site{}, policy{}, errRejected
	}
	return src.selectPin(entries)
}
func (src projectionSource) selectPin(entries []endpoint.Projection) (site, policy, error) {
	var pin site
	var permit policy
	for _, v := range entries {
		if v.Delegation == nil {
			continue
		}
		d := *v.Delegation
		target := d.Grant.Target
		if target.Address != src.Address || target.FrontendID != src.FrontendID || target.ListenerID != src.ListenerID {
			continue
		}
		if pin.Control != "" || d.AccountUUID != src.AccountUUID || v.Binding != d.Binding ||
			!time.Now().Before(v.FreshUntil) {
			return site{}, policy{}, errRejected
		}
		pin = site{Control: src.Control, Target: target, Network: v.Network, Binding: d.Binding, AccountUUID: d.AccountUUID,
			ReservationRevision: d.ReservationRevision}
		permit = policy{ClientSHA256: v.ClientSHA256, Delegation: d}
	}
	if !pin.valid() || !pin.approves(permit) {
		return site{}, policy{}, errRejected
	}
	return pin, permit, nil
}
func (src projectionSource) matches(pin site, p policy) bool {
	current, permit, e := src.read()
	return e == nil && reflect.DeepEqual(current, pin) && permit == p
}

// A refreshed authorization can preserve only a durable receipt for the
// identical, already applied plan. Never infer it from the member address.
func (src projectionSource) authorize(st *state, p policy) bool {
	if !src.matches(st.Site, p) {
		return false
	}
	return accept(st, p)
}
func accept(st *state, p policy) bool {
	id := p.Delegation.Grant.GrantID
	prev, exists := st.Grants[id]
	if exists {
		return prev.Active && prev.Policy == p
	}
	var prior entry
	for _, original := range st.Grants {
		old := original.Policy.Delegation
		old.Grant.GrantID = id
		old.Grant.ValidUntil = p.Delegation.Grant.ValidUntil
		if old == p.Delegation && original.Active {
			prior = original
		}
	}
	if st.replace([]policy{p}) != nil {
		return false
	}
	next := st.Grants[id]
	next.Added = prior.Added
	next.Removed = prior.Removed
	st.Grants[id] = next
	return true
}

// A durable first-use marker prevents a missing state file from becoming
// an empty member set after restart. The original site remains pinned.
func (src projectionSource) initialize(d directory, pin site) error {
	marker := filepath.Join(string(d), "projection.guard")
	if _, e := os.Lstat(marker); e == nil {
		_, e = d.inspect(pin)
		return e
	}
	if _, e := os.Lstat(filepath.Join(string(d), stateFile)); !os.IsNotExist(e) {
		return errRejected
	}
	f, e := os.OpenFile(marker, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return errRejected
	}
	if f.Close() != nil {
		return errRejected
	}
	return d.transaction(true, func(st *state) (bool, error) {
		*st = state{Site: pin, Revision: rand.Text(), Members: []cloud.Member{}, Grants: map[string]entry{}}
		return true, nil
	})
}

func runProjected(d directory, input io.Reader) error {
	var src projectionSource
	raw, e := read(input, inputLimit)
	if e != nil || decode(raw, &src) != nil || !filepath.IsAbs(src.File) || src.Address == "" || src.Control == "" ||
		src.AccountUUID == "" || src.ListenerID == "" || src.FrontendID == "" {
		return errRejected
	}
	if _, err := os.Lstat(filepath.Join(string(d), "projection.guard")); err == nil {
		state, inspectErr := d.inspect(site{})
		if inspectErr != nil || state.Site.Control != src.Control || state.Site.Target.Address != src.Address ||
			state.Site.Target.FrontendID != src.FrontendID || state.Site.Target.ListenerID != src.ListenerID ||
			state.Site.AccountUUID != src.AccountUUID {
			return errRejected
		}
		return serve(d, &src)
	}
	for {
		pin, _, err := src.read()
		if err == nil {
			if src.initialize(d, pin) != nil {
				return errRejected
			}
			return serve(d, &src)
		}
		time.Sleep(2 * time.Second)
	}
}
