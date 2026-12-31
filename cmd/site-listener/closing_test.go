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
	"context"
	"io"
	"net"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
)

func TestClosingStream(t *testing.T) {
	s, p := listener(t)
	pin := s.pin
	s.dir = directory(t.TempDir())
	if err := os.Chmod(string(s.dir), 0700); err != nil {
		t.Fatal(err)
	}
	if err := (projectionSource{}).initialize(s.dir, pin); err != nil {
		t.Fatal(err)
	}
	target, scope := pin.Target, pin.Target.Key.Scope
	o := &observer{observerConfig: observerConfig{Control: pin.Control, Namespace: scope.Namespace,
		Frontend: lease.Frontend{Site: lease.Site{Platform: scope.Platform, ServerVersion: target.ServerVersion,
			ConnectionID: scope.ConnectionID, AccountUUID: pin.AccountUUID,
			Project: scope.Project, NetworkID: target.Key.NetworkID},
			Mode: target.Mode, Host: target.Address, Port: 6443, ReservationID: target.ReservationID,
			FrontendID: target.FrontendID, ListenerID: target.ListenerID, Owner: target.Owner}}}
	s.observer = o
	l := lease.Lease{Binding: pin.Binding, Frontend: o.Frontend, ReservationRevision: pin.ReservationRevision,
		Namespace: scope.Namespace}
	change := func(on bool) {
		t.Helper()
		if err := s.dir.transaction(false, func(st *state) (bool, error) {
			st.Members = st.Members[:0]
			if on {
				m := p.Delegation.Grant.Plan.New
				m.Address = "127.0.0.1"
				st.Members = append(st.Members, m)
			}
			return true, nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	change(true)
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	if err = ln.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	in, client := net.Pipe()
	defer func() { _ = client.Close() }()
	done := make(chan struct{})
	service := ":" + strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	go func() { s.proxyPort(in, service); close(done) }()
	backend, err := ln.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = backend.Close() }()
	inspect := func(closing bool, projection site, hold lease.Lease) error {
		return o.inspect(s.dir, projection, hold, closing, &lease.Observation{})
	}
	if inspect(true, site{}, l) == nil {
		t.Fatal("drained with member")
	}
	change(false)
	other := l
	other.RequestUID = "another-request"
	if inspect(false, site{}, l) != nil || inspect(true, pin, l) == nil || inspect(true, site{}, other) == nil {
		t.Fatal("unsafe drain gates")
	}
	if err = s.dir.transaction(false, func(st *state) (bool, error) {
		p.Delegation.Grant.Plan.Old = p.Delegation.Grant.Plan.New
		st.Grants["pending"] = entry{Added: true, Policy: p}
		return true, nil
	}); err != nil {
		t.Fatal(err)
	}
	if inspect(true, site{}, l) == nil {
		t.Fatal("drained during replacement")
	}
	if err = s.dir.transaction(false, func(st *state) (bool, error) {
		delete(st.Grants, "pending")
		return true, nil
	}); err != nil {
		t.Fatal(err)
	}
	assertTransfer(t, client, backend)
	var buf [1]byte
	if o.inspect(s.dir, site{}, l, true, &lease.Observation{}) == nil {
		t.Fatal("premature fence")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("detached member retains idle proxy")
	}
	if _, err = client.Read(buf[:]); err != io.EOF {
		t.Fatalf("client leg: %v", err)
	}
	if _, err = backend.Read(buf[:]); err != io.EOF {
		t.Fatalf("backend leg: %v", err)
	}
	if o.streams.Load() != 0 {
		t.Fatal("stream count")
	}
	if st, e := s.dir.inspect(pin); e != nil || st.Fenced {
		t.Fatal("fenced before independent observation")
	}
	var proof lease.Observation
	if err = o.inspect(s.dir, site{}, l, true, &proof); err != nil || proof.Fenced != l.Binding {
		t.Fatal("missing fence after recheck", err)
	}
}

func TestDrainDuringDial(t *testing.T) {
	s, _ := listener(t)
	o := &observer{}
	in, peer := net.Pipe()
	defer func() { _ = peer.Close() }()
	defer func() { _ = in.Close() }()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r := &route{pin: s.pin, in: in, cancel: cancel}
	if !o.track(r) {
		t.Fatal("unable to open")
	}
	other := s.pin
	other.Binding.RequestUID = "new-request"
	o.drain(other)
	if ctx.Err() != nil {
		t.Fatal("another request canceled the dial")
	}
	o.drain(s.pin)
	out, client := net.Pipe()
	defer func() { _ = out.Close() }()
	defer func() { _ = client.Close() }()
	if ctx.Err() == nil || o.attach(r, out) || o.track(&route{pin: s.pin}) {
		t.Fatal("late dial or stale snapshot revived")
	}
	o.untrack(r)
	if !o.track(&route{pin: other}) {
		t.Fatal("independent binding rejected")
	}
}

func assertTransfer(t *testing.T, client, backend net.Conn) {
	t.Helper()
	var err error
	if err = client.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err = backend.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err = client.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
	var buf [1]byte
	if _, err = io.ReadFull(backend, buf[:]); err != nil || buf[0] != 'a' {
		t.Fatalf("detached but live: %v", err)
	}
	if _, err = backend.Write([]byte("b")); err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadFull(client, buf[:]); err != nil || buf[0] != 'b' {
		t.Fatalf("lost response: %v", err)
	}
}
