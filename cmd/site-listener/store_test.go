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
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	auto "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/frontend"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
)

const (
	client = "client"
	node   = "192.0.2.0/24"
	api    = "/capz/v1/members"
)

func listener(t *testing.T) (server, policy) {
	t.Helper()
	scope := c.Scope{Platform: c.Cloud, Namespace: "tenant", Project: "project", ConnectionID: "connection"}
	key := network.Key{Scope: scope, ClusterUID: "cluster", NetworkID: "basic"}
	target := cloud.Target{Key: key, Mode: "ExternalTCP", Port: 6443, Address: "192.0.2.10", ServerVersion: "fixture",
		ReservationID: "reserved", FrontendID: "frontend", ListenerID: "listener", Owner: "owner"}
	inventory := cloud.EndpointNetwork{Type: "L3BasicNetwork", DHCP: true, Userdata: true, Ranges: []network.Range{{
		CIDR: node, NetworkID: key.NetworkID, Start: "192.0.2.11", End: "192.0.2.99", Gateway: "192.0.2.1"}}}
	cfg := site{Control: "192.0.2.10:9443", Target: target, Network: inventory, AccountUUID: "account",
		ReservationRevision: "rv",
		Binding:             lease.Binding{RequestUID: "request", ClusterUID: "cluster", InfrastructureUID: "infra"}}
	member := cloud.Member{Address: "192.0.2.11", NICID: "first", Binding: c.Binding{Scope: scope,
		ClusterUID: key.ClusterUID, MachineUID: "machine", VMUUID: "vm"}}
	g := cloud.Grant{GrantID: "attach", Plan: cloud.Plan{ID: "initial", New: member}, Target: target,
		ValidUntil: time.Now().UTC().Add(time.Minute), Exclusive: true, ManagementRoute: true, NodeReturnRoute: true,
		HealthRoute: true, DelegateMembers: true, NodeCIDR: node, PodCIDR: "10.32.0.0/16", ServiceCIDR: "10.96.0.0/16",
		ManagementCIDR: "198.51.100.0/24", Reserved: target.Address + "/32", IPSAN: target.Address}
	p := policy{ClientSHA256: digest([]byte(client)), Delegation: auto.Delegation{Grant: g, Binding: cfg.Binding,
		AccountUUID: cfg.AccountUUID, ReservationRevision: cfg.ReservationRevision}}
	path := t.TempDir()
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	s := server{pin: cfg, dir: directory(path)}
	data, err := json.Marshal(cfg)
	if err != nil || run("init", s.dir, bytes.NewReader(data)) != nil {
		t.Fatal("cannot initialize")
	}
	if grant(s, p) != nil {
		t.Fatal("cannot authorize")
	}
	return s, p
}

func grant(s server, p ...policy) error {
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return run("authorize", s.dir, bytes.NewReader(data))
}

func request(t *testing.T, s server, p policy, x *cloud.Change, code int) auto.Reply {
	t.Helper()
	q := auto.Request{Nonce: rand.Text(), Expected: p.Delegation, Change: x}
	out, status := s.execute(t.Context(), p, q)
	if status != code {
		t.Fatalf("status %d, want %d", status, code)
	}
	return out
}

func add(p policy, revision string) cloud.Change {
	g := p.Delegation.Grant
	return cloud.Change{Target: g.Target, GrantID: g.GrantID, PlanID: g.Plan.ID, Revision: revision, Add: true,
		Member: g.Plan.New}
}

func TestDurable(t *testing.T) {
	s, p := listener(t)
	revision := request(t, s, p, nil, 200).Snapshot.Revision
	x := add(p, revision)
	// Several writers read the same version. Exactly one receives a commit.
	var wg sync.WaitGroup
	results := make(chan int, 5)
	for range cap(results) {
		wg.Go(func() {
			_, code := s.execute(t.Context(), p, auto.Request{Nonce: rand.Text(), Expected: p.Delegation, Change: &x})
			results <- code
		})
	}
	wg.Wait()
	close(results)
	ok := 0
	for n := range results {
		if n == 200 {
			ok++
		} else if n != 409 {
			t.Fatal(n)
		}
	}
	if ok != 1 {
		t.Fatal(ok)
	}
	after := request(t, s, p, nil, 200)
	if !*after.Added || *after.Removed || after.Snapshot.Revision == revision || len(after.Snapshot.Members) != 1 {
		t.Fatal("lost receipt")
	}
	x.Revision = after.Snapshot.Revision
	request(t, s, p, &x, 409)
	x.Add = false
	request(t, s, p, &x, 403)
	if err := run("authorize", s.dir, strings.NewReader("[]")); err != nil {
		t.Fatal(err)
	}
	request(t, s, p, nil, 403)
	if grant(s, p) == nil {
		t.Fatal("resurrected grant")
	}
	table, err := s.dir.inspect(s.pin)
	if err != nil || len(table.Members) != 1 || table.Revision != x.Revision {
		t.Fatal("revocation altered routing table")
	}
}

func TestInvalidChanges(t *testing.T) {
	s, p := listener(t)
	original := request(t, s, p, nil, 200).Snapshot
	for _, mutate := range []func(*policy){
		func(v *policy) { v.ClientSHA256 = digest([]byte("other")) },
		func(v *policy) { v.Delegation.Retiring = true },
		func(v *policy) { v.Delegation.AccountUUID = "other" },
		func(v *policy) { v.Delegation.Grant.ValidUntil = time.Now().Add(-time.Hour) },
		func(v *policy) { v.Delegation.Grant.Target.Key.Scope.Project = "someone" },
		func(v *policy) { v.Delegation.Grant.Plan.New.Address = "127.0.0.1" },
		func(v *policy) { v.Delegation.Grant.Plan.New.Binding.MachineUID = "another" },
		func(v *policy) { v.Delegation.Grant.DelegateMembers = false },
	} {
		forged := p
		mutate(&forged)
		if grant(s, forged) == nil {
			t.Fatal("accepted drift")
		}
		request(t, s, forged, nil, 403)
	}
	if grant(s, p, p) == nil {
		t.Fatal("duplicate")
	}
	x := add(p, original.Revision)
	x.Member.NICID = "other"
	request(t, s, p, &x, 403)
	r := request(t, s, p, nil, 200)
	if *r.Added || r.Snapshot.Revision != original.Revision {
		t.Fatal("mutation on rejection")
	}
}

func TestCommitFence(t *testing.T) {
	s, p := listener(t)
	original := request(t, s, p, nil, 200).Snapshot.Revision
	if s.dir.transaction(false, func(st *state) (bool, error) {
		st.Revision = "late"
		st.canCommit = func() bool { return false }
		return true, nil
	}) == nil {
		t.Fatal("expired write committed")
	}
	if request(t, s, p, nil, 200).Snapshot.Revision != original {
		t.Fatal("lost original")
	}
	path := filepath.Join(string(s.dir), stateFile)
	if err := os.WriteFile(path, []byte("torn"), 0600); err != nil {
		t.Fatal(err)
	}
	request(t, s, p, nil, 503)
	if _, err := s.dir.inspect(s.pin); err == nil {
		t.Fatal("reinitialized corrupt file")
	}
}

func TestHTTP(t *testing.T) {
	s, p := listener(t)
	data, err := json.Marshal(auto.Request{Nonce: "opaque", Expected: p.Delegation})
	if err != nil {
		t.Fatal(err)
	}
	check := func(body, caller string, code int) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, api, strings.NewReader(body))
		cert := &x509.Certificate{Raw: []byte(caller), NotAfter: time.Now().Add(time.Hour)}
		r.Header.Set("Content-Type", "application/json")
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert},
			VerifiedChains: [][]*x509.Certificate{{cert}}}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != code || code != 200 && w.Body.Len() != 0 {
			t.Fatal(w.Code)
		}
	}
	check(string(data), client, 200)
	check(string(data), "other", 403)
	check(strings.Replace(string(data), `"Change":null`, `"Change":{}`, 1), client, 400)
	for _, k := range []string{"Nonce", "Unknown"} {
		check(fmt.Sprintf(`{"%s":"wrong",%s`, k, data[1:]), client, 400)
	}
}

func TestReplacementFence(t *testing.T) {
	s, p := listener(t)
	current := request(t, s, p, nil, 200).Snapshot
	x := add(p, current.Revision)
	current = request(t, s, p, &x, 200).Snapshot
	swap := p
	g := &swap.Delegation.Grant
	g.GrantID = "swap"
	g.Plan.ID = g.GrantID
	g.Plan.Old = g.Plan.New
	g.Plan.New.NICID = "second"
	g.Plan.New.Address = "192.0.2.12"
	g.Plan.New.Binding.MachineUID = "next"
	g.Plan.New.Binding.VMUUID = "next-vm"
	retire := p
	retire.Delegation.Retiring = true
	old := &retire.Delegation.Grant
	old.GrantID = "retire"
	old.Plan = cloud.Plan{ID: old.GrantID, Old: g.Plan.Old}
	if grant(s, p, swap, retire) != nil {
		t.Fatal("grants")
	}
	x = add(swap, current.Revision)
	current = request(t, s, swap, &x, 200).Snapshot
	remove := cloud.Change{Target: old.Target, Revision: current.Revision, PlanID: old.Plan.ID,
		GrantID: old.GrantID, Member: old.Plan.Old}
	request(t, s, retire, &remove, 409)
	if grant(s, retire) != nil {
		t.Fatal("revoke")
	}
	request(t, s, retire, &remove, 409)
	request(t, s, swap, nil, 403)
	after := request(t, s, retire, nil, 200)
	if after.Snapshot.Revision != current.Revision || len(after.Snapshot.Members) != 2 {
		t.Fatal("lost replacement")
	}
}

func TestResumeReplacement(t *testing.T) {
	s, attach := listener(t)
	x := add(attach, request(t, s, attach, nil, 200).Snapshot.Revision)
	request(t, s, attach, &x, 200)
	swap := attach
	g := &swap.Delegation.Grant
	g.GrantID = "swap"
	g.Plan.ID = "next"
	g.Plan.Old = g.Plan.New
	g.Plan.New.Address = "192.0.2.12"
	g.Plan.New.NICID = "second"
	g.Plan.New.Binding.MachineUID = "machine-two"
	g.Plan.New.Binding.VMUUID = "vm-two"
	if grant(s, swap) != nil {
		t.Fatal("authorize")
	}
	x = add(swap, request(t, s, swap, nil, 200).Snapshot.Revision)
	rev := request(t, s, swap, &x, 200).Snapshot.Revision
	observed, err := s.dir.inspect(s.pin)
	if err != nil {
		t.Fatal(err)
	}
	// Two dials saw the identical route before either one failed.
	for range 2 {
		if err := s.fenceFallback(observed, g.GrantID); err != nil {
			t.Fatal(err)
		}
		after := request(t, s, swap, nil, 200)
		if after.Snapshot.Revision == rev {
			t.Fatal("fallback failed to fence a fresh probe")
		}
		rev = after.Snapshot.Revision
	}
	if run("authorize", s.dir, strings.NewReader("[]")) != nil {
		t.Fatal("revoke")
	}
	request(t, s, swap, nil, 403)
	next := swap
	next.ClientSHA256 = digest([]byte("renewed"))
	next.Delegation.Grant.GrantID = "new-grant"
	mismatch := next
	mismatch.Delegation.Grant.GrantID = "mismatch"
	mismatch.Delegation.Grant.Plan.ID = "different-plan"
	if grant(s, mismatch) != nil || *request(t, s, mismatch, nil, 200).Added {
		t.Fatal("unrelated plan inherited receipt")
	}
	if grant(s, next) != nil {
		t.Fatal("resume")
	}
	request(t, s, swap, nil, 403)
	r := request(t, s, next, nil, 200)
	if !*r.Added || *r.Removed || r.Snapshot.Revision == rev {
		t.Fatal("wrong receipt")
	}
	x = cloud.Change{Target: g.Target, GrantID: next.Delegation.Grant.GrantID,
		PlanID: g.Plan.ID, Member: g.Plan.Old, Revision: r.Snapshot.Revision}
	if !*request(t, s, next, &x, 200).Removed {
		t.Fatal("resume did not complete")
	}
	if s.fenceFallback(observed, g.GrantID) == nil {
		t.Fatal("obsolete route survived replacement")
	}
}
