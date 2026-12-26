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

package network

import (
	"context"
	"net/netip"
	"testing"
	"time"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
)

const (
	nodePool   = "10.20.0.0/24"
	endpointIP = "10.20.0.10"
)

type facts struct {
	ranges                     []Range
	available                  bool
	rangeReason, addressReason c.Reason
	checks                     int
}

func (f *facts) Ranges(context.Context, Key) ([]Range, c.Reason) { return f.ranges, f.rangeReason }
func (f *facts) Available(context.Context, Key, netip.Addr) (bool, c.Reason) {
	f.checks++
	return f.available, f.addressReason
}

func sample() (Key, Reservation, *facts) {
	k := Key{Scope: c.Scope{Namespace: "team-a", Project: "project-a", ConnectionID: "conn", Platform: c.Cloud}, NetworkID: "l3", ClusterUID: "cluster"}
	r := Reservation{Key: k, ID: "lease", Endpoint: clusterv1.APIEndpoint{Host: endpointIP, Port: 6443},
		ManagementCIDR: "10.10.0.0/24", NodeCIDR: nodePool, PodCIDR: "10.32.0.0/16", ServiceCIDR: "10.96.0.0/16",
		Exclusive: true, RouteVerified: true, SANVerified: true, StaticIPAllowed: true, ValidUntil: time.Now().Add(time.Hour)}
	f := &facts{available: true, ranges: []Range{{NetworkID: k.NetworkID, CIDR: nodePool, Start: "10.20.0.2", End: "10.20.0.220", Gateway: "10.20.0.1"}}}
	return k, r, f
}

func TestReservation(t *testing.T) {
	k, r, f := sample()
	r.ServiceCIDR = "10.33.0.0/16"
	result := Preflight(t.Context(), f, k, r)
	if !result.Ready() || result.Endpoint != r.Endpoint || result.ReservationID != r.ID || f.checks != 1 {
		t.Fatal("missing endpoint or reservation")
	}
}

func TestInvalidReservation(t *testing.T) {
	for _, tc := range []struct {
		field  string
		mutate func(*Reservation)
	}{
		{"network.podCIDR", func(r *Reservation) { r.PodCIDR = "10.20.0.0/16" }},
		{"network.podCIDR", func(r *Reservation) { r.PodCIDR = r.ManagementCIDR }},
		{"network.serviceCIDR", func(r *Reservation) { r.ServiceCIDR = "10.32.128.0/17" }},
		{"network.serviceCIDR", func(r *Reservation) { r.ServiceCIDR = r.PodCIDR }},
		{nodeField, func(r *Reservation) { r.NodeCIDR = "10.20.0.1/24" }},
		{nodeField, func(r *Reservation) { r.NodeCIDR = "10.20.0.0/33" }},
		{nodeField, func(r *Reservation) { r.NodeCIDR = "2001:db8::/64" }},
		{networkField, func(r *Reservation) { r.Key.Scope.ConnectionID = "changed" }},
		{networkField, func(r *Reservation) { r.Key.ClusterUID = "changed" }},
		{hostField, func(r *Reservation) { r.Endpoint.Host = "10.20.0.0" }},
		{hostField, func(r *Reservation) { r.Endpoint.Host = "10.20.0.255" }},
		{hostField, func(r *Reservation) { r.Endpoint.Host = "10.20.0.1" }},
		{hostField, func(r *Reservation) { r.Endpoint.Host = "10.20.0.245" }},
		{hostField, func(r *Reservation) { r.Endpoint.Host = "10.21.0.10" }},
		{hostField, func(r *Reservation) { r.ID = "" }},
		{hostField, func(r *Reservation) { r.ValidUntil = time.Now().Add(-time.Second) }},
		{hostField, func(r *Reservation) { r.Exclusive = false }},
		{hostField, func(r *Reservation) { r.StaticIPAllowed = false }},
		{hostField, func(r *Reservation) { r.RouteVerified = false }},
		{hostField, func(r *Reservation) { r.SANVerified = false }},
		{"endpoint.port", func(r *Reservation) { r.Endpoint.Port = 443 }},
	} {
		k, r, f := sample()
		tc.mutate(&r)
		result := Preflight(t.Context(), f, k, r)
		if result.Ready() || result.Field != tc.field || result.Endpoint.Host != "" || result.Recheck || f.checks != 0 {
			t.Errorf("failed to block %s, reason %s", tc.field, result.Reason)
		}
	}
}

func TestNetworkEvidence(t *testing.T) {
	for _, tc := range []struct {
		mutate  func(*facts)
		field   string
		recheck bool
	}{
		{func(f *facts) { f.rangeReason = c.Timeout }, networkField, true},
		{func(f *facts) { f.addressReason = c.TransportFailure }, hostField, true},
		{func(f *facts) { f.addressReason = c.RateLimited }, hostField, true},
		{func(f *facts) { f.available = false }, hostField, false},
		{func(f *facts) { f.ranges[0].CIDR = "10.20.0.0/22" }, nodeField, false},
		{func(f *facts) { f.ranges[0].NetworkID = "other" }, networkField, false},
		{func(f *facts) { f.ranges = append(f.ranges, f.ranges[0]) }, hostField, false},
		{func(f *facts) { f.ranges[0].End = f.ranges[0].Gateway }, nodeField, false},
	} {
		k, r, f := sample()
		tc.mutate(f)
		result := Preflight(t.Context(), f, k, r)
		if result.Ready() || result.Field != tc.field || result.Recheck != tc.recheck || result.ReservationID != "" {
			t.Errorf("wrong disposition for %s", tc.field)
		}
	}
}
