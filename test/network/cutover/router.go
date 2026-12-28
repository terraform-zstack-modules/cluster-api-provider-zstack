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
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	lb "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/loadbalancer"
)

// The isolated listener has no configuration API. Membership is read from
// the actual CAS table, not a replica or a file periodically reloaded.
type router struct {
	destination      func(string) string
	frontend         net.Listener
	table            *lb.Listener
	management, node netip.Prefix
	mu               sync.Mutex
	clients          map[net.Conn]cloud.Member
	next             int
}

func bind(ctx context.Context, g cloud.Grant, l *lb.Listener) *router {
	node, _ := netip.ParsePrefix(g.NodeCIDR)
	management, _ := netip.ParsePrefix(g.ManagementCIDR)
	ip, _ := netip.ParseAddr(g.Target.Address)
	if !ip.Is4() || !ip.IsPrivate() || !node.Contains(ip) || !management.IsValid() || g.Target.Port != 6443 {
		return nil
	}
	s, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", net.JoinHostPort(ip.String(), "6443"))
	if err != nil {
		return nil
	}
	return &router{frontend: s, destination: func(ip string) string { return net.JoinHostPort(ip, "6443") },
		table: l, management: management, node: node, clients: make(map[net.Conn]cloud.Member)}
}

func (r *router) serve(ctx context.Context) {
	for {
		conn, err := r.frontend.Accept()
		if err != nil {
			return
		}
		addr := conn.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
		if !r.node.Contains(addr) && !r.management.Contains(addr) {
			_ = conn.Close()
			continue
		}
		r.mu.Lock()
		members := r.table.Inventory().Members
		if len(members) == 0 || len(r.clients) >= 128 {
			r.mu.Unlock()
			_ = conn.Close()
			continue
		}
		m := members[r.next%len(members)]
		r.next++
		r.clients[conn] = m
		r.mu.Unlock()
		go r.pipe(ctx, conn, m.Address)
	}
}

func (r *router) pipe(ctx context.Context, in net.Conn, ip string) {
	defer func() {
		_ = in.Close()
		r.mu.Lock()
		delete(r.clients, in)
		r.mu.Unlock()
	}()
	out, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", r.destination(ip))
	if err != nil {
		return
	}
	defer func() { _ = out.Close() }()
	until := time.Now().Add(time.Minute)
	if in.SetDeadline(until) != nil || out.SetDeadline(until) != nil {
		return
	}
	go func() { _, _ = io.Copy(out, in); _ = out.Close() }()
	_, _ = io.Copy(in, out)
}

func (r *router) prune() {
	r.mu.Lock()
	defer r.mu.Unlock()
	members := r.table.Inventory().Members
	for conn, m := range r.clients {
		if !slices.Contains(members, m) {
			_ = conn.Close()
		}
	}
}

// Independently confirm the original socket is still listening even with
// an empty pool. This check is never used as an API readiness signal.
func (r *router) retained(ctx context.Context) bool {
	addr := r.frontend.Addr().String()
	conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp4", addr)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
