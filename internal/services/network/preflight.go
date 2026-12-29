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

// Package network checks the v0.1 exclusive first-control-plane reservation.
// It does not allocate, release or modify addresses.
package network

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

type Key struct {
	Scope                 c.Scope
	ClusterUID, NetworkID string
}

// Reservation is supplied by the trusted network administrator for a managed
// endpoint. CIDRs include the authenticated management network and current
// cluster declarations. The router and SAN checks apply to this exact endpoint.
// FirstCreate is populated from the protected binding before VM submission.
type Reservation struct {
	Key                                                    Key
	ID                                                     string
	Endpoint                                               clusterv1.APIEndpoint
	ManagementCIDR, NodeCIDR, PodCIDR, ServiceCIDR         string
	Exclusive, RouteVerified, SANVerified, StaticIPAllowed bool
	ValidUntil                                             time.Time
	FirstCreate                                            c.Operation
}

// Resolve reads current, authoritative reservation and authorization evidence.
// The caller's desired IP or an availability check cannot grant exclusivity.
type Resolve func(context.Context, Key) (Reservation, c.Reason)

type Range struct {
	NetworkID string `json:"networkID"`
	CIDR      string `json:"cidr"`
	Start     string `json:"start"`
	End       string `json:"end"`
	Gateway   string `json:"gateway"`
}

// Reader is deliberately read-only. The session must already have passed
// scoped network, bootstrap and permission checks.
type Reader interface {
	Ranges(context.Context, Key) ([]Range, c.Reason)
	Available(context.Context, Key, netip.Addr) (bool, c.Reason)
}

type Checker interface {
	Preflight(context.Context, Key) Result
}

type Result struct {
	Endpoint      clusterv1.APIEndpoint
	ReservationID string
	Field, Reason string
	Failure       c.Reason
	Recheck       bool
}

func (r Result) Ready() bool {
	return r.ReservationID != "" && r.Reason == "" && r.Failure == c.NoFailure
}

const (
	hostField    = "endpoint.host"
	networkField = "network.id"
	nodeField    = "network.nodeCIDR"
)

func blocked(field, reason string, failure c.Reason) Result {
	return Result{Field: field, Reason: reason, Failure: failure,
		Recheck: failure == c.Timeout || failure == c.TransportFailure || failure == c.RateLimited}
}

func checkCIDRs(r Reservation) (netip.Prefix, Result) {
	pools := [...]struct{ field, cidr string }{
		{"managementCIDR", r.ManagementCIDR}, {nodeField, r.NodeCIDR},
		{"network.podCIDR", r.PodCIDR}, {"network.serviceCIDR", r.ServiceCIDR},
	}
	var checked [len(pools)]netip.Prefix
	for i, pool := range pools {
		p, err := netip.ParsePrefix(pool.cidr)
		if err != nil || !p.Addr().Is4() || p != p.Masked() || p.String() != pool.cidr {
			return netip.Prefix{}, blocked(pool.field, "InvalidCIDR", c.InvalidRequest)
		}
		if slices.ContainsFunc(checked[:i], p.Overlaps) {
			return netip.Prefix{}, blocked(pool.field, "CIDROverlap", c.Conflict)
		}
		checked[i] = p
	}
	return checked[1], Result{}
}

func checkReservation(key Key, r Reservation) Result {
	switch {
	case r.Key != key || key.Scope.Platform != c.Cloud || key.Scope.ConnectionID == "" || key.Scope.Project == "" ||
		key.Scope.Namespace == "" || key.NetworkID == "":
		return blocked(networkField, "ScopeMismatch", c.ScopeMismatch)
	case strings.TrimSpace(r.ID) == "" || !r.Exclusive || !time.Now().Before(r.ValidUntil):
		return blocked(hostField, "ReservationUnverified", c.PermissionUnknown)
	case !r.StaticIPAllowed:
		return blocked(hostField, "StaticIPDenied", c.PermissionDenied)
	case !r.RouteVerified:
		return blocked(hostField, "RouteUnverified", c.Unsupported)
	case !r.SANVerified:
		return blocked(hostField, "SANUnverified", c.Unsupported)
	case r.Endpoint.Port != 6443:
		return blocked("endpoint.port", "InvalidPort", c.InvalidRequest)
	}
	return Result{}
}

func checkRanges(ranges []Range, key Key, node netip.Prefix, host netip.Addr) Result {
	matches := 0
	for _, item := range ranges {
		if item.NetworkID != key.NetworkID {
			return blocked(networkField, "NetworkMismatch", c.ScopeMismatch)
		}
		if item.CIDR != node.String() {
			return blocked(nodeField, "NetworkCIDRMismatch", c.ScopeMismatch)
		}
		start, e1 := netip.ParseAddr(item.Start)
		end, e2 := netip.ParseAddr(item.End)
		gateway, e3 := netip.ParseAddr(item.Gateway)
		if e1 != nil || e2 != nil || e3 != nil || !node.Contains(start) || !node.Contains(end) || !node.Contains(gateway) || end.Less(start) {
			return blocked(nodeField, "InvalidAddressRange", c.InvalidResponse)
		}
		if host == gateway {
			return blocked(hostField, "AddressInUse", c.Conflict)
		}
		if !host.Less(start) && !end.Less(host) {
			matches++
		}
	}
	if matches != 1 {
		return blocked(hostField, "AddressRangeUnverified", c.Unsupported)
	}
	return Result{}
}

func address(key Key, r Reservation) (netip.Prefix, netip.Addr, Result) {
	if issue := checkReservation(key, r); issue.Failure != c.NoFailure {
		return netip.Prefix{}, netip.Addr{}, issue
	}
	node, issue := checkCIDRs(r)
	if issue.Failure != c.NoFailure {
		return netip.Prefix{}, netip.Addr{}, issue
	}
	host, err := netip.ParseAddr(r.Endpoint.Host)
	if err != nil || !host.Is4() || !host.IsGlobalUnicast() || !node.Contains(host) || host == node.Addr() || !node.Contains(host.Next()) {
		return netip.Prefix{}, netip.Addr{}, blocked(hostField, "EndpointOutsideNetwork", c.InvalidRequest)
	}
	return node, host, Result{}
}

// ValidatePlan checks a pre-creation reservation against approved ranges. It
// cannot prove current availability or publish a live endpoint.
func ValidatePlan(r Reservation, ranges []Range) Result {
	node, host, issue := address(r.Key, r)
	if issue.Failure != c.NoFailure {
		return issue
	}
	if issue = checkRanges(ranges, r.Key, node, host); issue.Failure != c.NoFailure {
		return issue
	}
	return Result{ReservationID: r.ID}
}

// Preflight returns no publishable endpoint on any failure. Recheck requests
// another read after backoff and never authorizes a VM write.
func Preflight(ctx context.Context, reader Reader, key Key, r Reservation) Result {
	if key.ClusterUID == "" {
		return blocked(networkField, "ScopeMismatch", c.ScopeMismatch)
	}
	node, host, issue := address(key, r)
	if issue.Failure != c.NoFailure {
		return issue
	}
	if reader == nil {
		return blocked(networkField, "NetworkUnverified", c.Unsupported)
	}
	ranges, reason := reader.Ranges(ctx, key)
	if reason != c.NoFailure {
		return blocked(networkField, "NetworkQueryFailed", reason)
	}
	if issue = checkRanges(ranges, key, node, host); issue.Failure != c.NoFailure {
		return issue
	}
	available, reason := reader.Available(ctx, key, host)
	if reason != c.NoFailure {
		return blocked(hostField, "AddressQueryFailed", reason)
	}
	if !available {
		return blocked(hostField, "AddressInUse", c.Conflict)
	}
	if !time.Now().Before(r.ValidUntil) {
		return blocked(hostField, "ReservationExpired", c.PermissionUnknown)
	}
	return Result{ReservationID: r.ID, Endpoint: r.Endpoint}
}
