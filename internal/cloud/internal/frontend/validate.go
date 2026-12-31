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

package frontend

import (
	"net/netip"
	"slices"
	"strings"
	"time"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
)

func valid(values ...string) bool {
	for _, v := range values {
		if v == "" || strings.TrimSpace(v) != v {
			return false
		}
	}
	return true
}

func (t Target) check(platform c.Platform) c.Reason {
	k := t.Key
	if k.Scope.Platform != platform || (platform != c.Cloud && platform != c.ZSvirt) ||
		!valid(k.Scope.Namespace, k.Scope.ConnectionID, k.Scope.Project, k.ClusterUID, k.NetworkID) {
		return c.ScopeMismatch
	}
	if t.Mode != "ExternalTCP" || t.Port != 6443 {
		return c.Unsupported
	}
	if !valid(t.ServerVersion, t.ReservationID, t.FrontendID, t.ListenerID, t.Owner, t.Address) {
		return c.InvalidRequest
	}
	return c.NoFailure
}

func (g Grant) check(t Target) c.Reason {
	if g.Target != t {
		return c.ScopeMismatch
	}
	if !valid(g.GrantID) || !time.Now().Before(g.ValidUntil) {
		return c.PermissionUnknown
	}
	if !g.Exclusive {
		return c.Conflict
	}
	if !g.ManagementRoute || !g.NodeReturnRoute || !g.HealthRoute || g.IPSAN != t.Address {
		return c.Unsupported
	}
	return c.NoFailure
}

func usable(prefix netip.Prefix, addr netip.Addr) bool {
	return addr.Is4() && addr.IsGlobalUnicast() && prefix.Contains(addr) && addr != prefix.Addr() && prefix.Contains(addr.Next())
}

func (g Grant) checkNetwork(n Network) c.Reason {
	if n.Type != "L3BasicNetwork" || !n.DHCP || !n.Userdata || len(n.Ranges) == 0 {
		return c.Unsupported
	}
	return g.checkRanges(n.Ranges)
}

func (g Grant) checkRanges(ranges []network.Range) c.Reason {
	if len(ranges) == 0 {
		return c.Unsupported
	}
	var checked [4]netip.Prefix
	for i, cidr := range []string{g.NodeCIDR, g.ManagementCIDR, g.PodCIDR, g.ServiceCIDR} {
		p, err := netip.ParsePrefix(cidr)
		if err != nil || !p.Addr().Is4() || p != p.Masked() || slices.ContainsFunc(checked[:i], p.Overlaps) {
			return c.InvalidRequest
		}
		checked[i] = p
	}
	node := checked[0]
	ip, _ := netip.ParseAddr(g.Target.Address)
	reserved, err := netip.ParsePrefix(g.Reserved)
	if err != nil || reserved != reserved.Masked() || !node.Contains(reserved.Addr()) || reserved.Bits() < node.Bits() ||
		!usable(node, ip) || !reserved.Contains(ip) {
		return c.InvalidRequest
	}
	var gw netip.Addr
	for _, r := range ranges {
		if r.NetworkID != g.Target.Key.NetworkID || r.CIDR != g.NodeCIDR {
			return c.ScopeMismatch
		}
		start, _ := netip.ParseAddr(r.Start)
		end, _ := netip.ParseAddr(r.End)
		gateway, _ := netip.ParseAddr(r.Gateway)
		if !usable(node, start) || !usable(node, end) || !usable(node, gateway) || end.Less(start) ||
			gw.IsValid() && gateway != gw {
			return c.InvalidResponse
		}
		gw = gateway
		if reserved.Contains(gw) || reserved.Contains(start) || (!reserved.Addr().Less(start) && !end.Less(reserved.Addr())) {
			return c.Conflict
		}
	}
	return c.NoFailure
}

func (g Grant) member(m Member, n Network) bool {
	node, _ := netip.ParsePrefix(g.NodeCIDR)
	reserved, _ := netip.ParsePrefix(g.Reserved)
	ip, _ := netip.ParseAddr(m.Address)
	b := m.Binding
	return b.Scope == g.Target.Key.Scope && b.ClusterUID == g.Target.Key.ClusterUID &&
		valid(b.MachineUID, b.VMUUID, m.NICID) && usable(node, ip) && !reserved.Contains(ip) && ip.String() != n.Ranges[0].Gateway
}

func overlap(a, b Member) bool {
	return a.Address == b.Address || a.NICID == b.NICID || a.Binding.VMUUID == b.Binding.VMUUID ||
		a.Binding.MachineUID == b.Binding.MachineUID
}

func (g Grant) validPlan(p Plan, n Network) bool {
	old, next := p.Old != (Member{}), p.New != (Member{})
	return p == g.Plan && valid(p.ID) && (old || next) && (!old || g.member(p.Old, n)) && (!next || g.member(p.New, n)) &&
		(!old || !next || !overlap(p.Old, p.New))
}

// ValidateRanges checks only the address plan before a Cluster UID exists.
// Live network capabilities and grant identity still require Preflight.
func (g Grant) ValidateRanges(ranges []network.Range) c.Reason {
	return g.checkRanges(ranges)
}

// ValidateDelegation checks a site-supplied plan against the listener's
// independently registered address inventory. Live NIC ownership is checked
// by the existing management reconciliation immediately before changes.
func (g Grant) ValidateDelegation(t Target, n Network) c.Reason {
	if reason := t.check(t.Key.Scope.Platform); reason != c.NoFailure {
		return reason
	}
	if reason := g.check(t); reason != c.NoFailure {
		return reason
	}
	if reason := g.checkNetwork(n); reason != c.NoFailure {
		return reason
	}
	if !g.DelegateMembers || !g.validPlan(g.Plan, n) {
		return c.PermissionDenied
	}
	return c.NoFailure
}

// SupportsMember checks the live management network before a discovered NIC
// is returned. The independently issued grant adds its own reserved ranges.
func (n Network) SupportsMember(k network.Key, m Member) bool {
	if n.Type != "L3BasicNetwork" || !n.DHCP || !n.Userdata || len(n.Ranges) == 0 {
		return false
	}
	addr, err := netip.ParseAddr(m.Address)
	if err != nil {
		return false
	}
	for _, r := range n.Ranges {
		prefix, err := netip.ParsePrefix(r.CIDR)
		if err != nil || r.NetworkID != k.NetworkID || prefix != prefix.Masked() || !usable(prefix, addr) || r.Gateway == m.Address {
			return false
		}
	}
	return true
}
