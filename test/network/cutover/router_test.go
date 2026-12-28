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
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	lb "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/loadbalancer"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
)

func api(t *testing.T, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) == 0 || r.Host != "127.0.0.1:6443" || r.URL.Path != "/api/v1/namespaces/kube-system" {
			t.Error("changed client")
		}
		hits.Add(1)
		_, _ = io.WriteString(w, `{"metadata":{"name":"kube-system","uid":"original"}}`)
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestAuthenticatedRouting(t *testing.T) {
	var before, after atomic.Int32
	a, b := api(t, &before), api(t, &after)
	roots := x509.NewCertPool()
	roots.AddCert(a.Certificate())
	roots.AddCert(b.Certificate())
	target := cloud.Target{Address: "127.0.0.1", Port: 6443, Key: network.Key{
		Scope:      c.Scope{Platform: c.Cloud, Project: "test", Namespace: "ns", ConnectionID: "connection"},
		ClusterUID: "cluster"}}
	v := verifier{tls: &tls.Config{ServerName: target.Address, RootCAs: roots, MinVersion: tls.VersionTLS12,
		Certificates: a.TLS.Certificates}, uid: "original"}
	member := func(id string) cloud.Member {
		return cloud.Member{Binding: c.Binding{Scope: target.Key.Scope, ClusterUID: "cluster", VMUUID: id, MachineUID: id},
			Address: id, NICID: id}
	}
	old, next := member("10.0.0.2"), member("10.0.0.3")
	g := cloud.Grant{GrantID: "replace", Target: target, Plan: cloud.Plan{ID: "swap", Old: old, New: next},
		ValidUntil: time.Now().Add(time.Minute), Exclusive: true, DelegateMembers: true}
	d := g
	d.GrantID, d.Plan = "detach", cloud.Plan{ID: "cleanup", Old: next}
	table, reason := lb.NewListener(cloud.Snapshot{Target: target, Members: []cloud.Member{old},
		PassThrough: true, Exclusive: true, DelegateMembers: true}, g, d)
	if reason != c.NoFailure {
		t.Fatal(reason)
	}
	socket, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = socket.Close() }()
	dest := map[string]string{old.Address: a.Listener.Addr().String(), next.Address: b.Listener.Addr().String()}
	router := router{frontend: socket, table: table, node: netip.MustParsePrefix("127.0.0.0/8"),
		clients: make(map[net.Conn]cloud.Member), destination: func(ip string) string { return dest[ip] }}
	go router.serve(t.Context())
	probe := func() c.Reason { return v.authenticated(t.Context(), target, socket.Addr().String()) }
	if probe() != c.NoFailure || before.Load() != 1 || after.Load() != 0 {
		t.Fatal("initial target")
	}
	apply := func(grant cloud.Grant, m cloud.Member, add bool) {
		cl := lb.Client{Grant: grant, Store: table}
		x := cloud.Change{Target: target, PlanID: grant.Plan.ID, GrantID: grant.GrantID,
			Revision: table.Inventory().Revision, Member: m, Add: add}
		if cl.Apply(t.Context(), x) != c.NoFailure {
			t.Fatal("change failed")
		}
		router.prune()
	}
	apply(g, next, true)
	apply(g, old, false)
	if probe() != c.NoFailure || before.Load() != 1 || after.Load() != 1 {
		t.Fatal("old backend still active")
	}
	v.uid = "different"
	if probe() != c.InvalidResponse {
		t.Fatal("wrong cluster accepted")
	}
	v.uid = "original"
	v.tls = v.tls.Clone()
	v.tls.ServerName = "192.0.2.25"
	if probe() != c.TransportFailure {
		t.Fatal("wrong SAN accepted")
	}
	apply(d, next, false)
	if len(table.Inventory().Members) != 0 || !router.retained(t.Context()) {
		t.Fatal("listener released")
	}
}

func TestInterruptionWindow(t *testing.T) {
	var log timeline
	base := time.Now().UTC()
	for i, r := range []c.Reason{c.NoFailure, c.Timeout, c.InvalidResponse, c.NoFailure, c.NoFailure} {
		at := base.Add(time.Second * time.Duration(i))
		log.append(sample{at, at.Add(time.Millisecond), r})
	}
	if len(log.Gaps) != 1 || log.Gaps[0] != [2]time.Time{base, base.Add(3*time.Second + time.Millisecond)} {
		t.Fatal("lost interruption bounds")
	}
}
