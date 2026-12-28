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

package zsvirt

import (
	"bytes"
	"context"
	"maps"
	"net"
	"net/netip"
	"slices"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/internal/frontend"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
)

const rangeQueryAPI = "org.zstack.header.network.l3.APIQueryIpRangeMsg"

// Only use the L3 view visible to this project. A port group or the presence
// of an external listener is not evidence of DHCP or metadata delivery.
type endpointL3 struct {
	networkRow
	Type, Category     string
	IPVersion          int
	System, EnableIPAM *bool
	IPRanges           []endpointRange
}

type endpointRange struct {
	UUID, L3NetworkUUID, NetworkCIDR, StartIP, EndIP, Gateway, Netmask string
	IPVersion, PrefixLen                                               int
}

func (s *session) endpointScope(k network.Key) bool {
	return s.id != "" && k.Scope.Platform == c.ZSvirt && k.Scope == s.scope && k.Scope == s.caps.Scope &&
		k.NetworkID == s.caps.NetworkID && uuid.MatchString(k.NetworkID) && uid.MatchString(k.ClusterUID)
}

func (s *session) Network(ctx context.Context, k network.Key) (frontend.Network, c.Reason) {
	if !s.endpointScope(k) {
		return frontend.Network{}, c.ScopeMismatch
	}
	// The original session loan may predate a role or network change.
	profile := s.resolve(ctx, k.Scope, s.account, k.NetworkID)
	if profile.Scope != k.Scope || profile.AccountUUID != s.account || profile.NetworkID != k.NetworkID {
		return frontend.Network{}, c.ScopeMismatch
	}
	if !profile.ProtectedBindings || profile.MaxBootstrapBytes <= 0 || !slices.Contains(profile.APIs[c.CatalogUse], rangeQueryAPI) {
		return frontend.Network{}, c.PermissionUnknown
	}
	current, reason := s.permissions(ctx, profile)
	if reason != c.NoFailure {
		return frontend.Network{}, reason
	}
	for _, grant := range grants {
		if current[grant] != c.Allowed {
			return frontend.Network{}, c.PermissionDenied
		}
	}
	nets, reason := query[endpointL3](ctx, s, "l3-networks", "uuid="+k.NetworkID)
	if reason != c.NoFailure {
		return frontend.Network{}, reason
	}
	if len(nets) != 1 || nets[0].UUID != k.NetworkID {
		return frontend.Network{}, c.ScopeMismatch
	}
	n := nets[0]
	if n.State != stateEnabled || n.Type != "L3BasicNetwork" || n.Category != "Private" || n.IPVersion != 4 ||
		n.System == nil || *n.System || n.EnableIPAM == nil || !*n.EnableIPAM {
		return frontend.Network{}, c.Unsupported
	}
	if reason = n.services(); reason != c.NoFailure {
		return frontend.Network{}, reason
	}
	rows, reason := query[endpointRange](ctx, s, "l3-networks/ip-ranges", "l3NetworkUuid="+k.NetworkID)
	if reason != c.NoFailure {
		return frontend.Network{}, reason
	}
	return n.inventory(rows)
}

func (n endpointL3) services() c.Reason {
	seen := map[string]bool{}
	for _, svc := range n.NetworkServices {
		kind := svc.NetworkServiceType
		if kind != "DHCP" && kind != "Userdata" {
			continue
		}
		if svc.L3NetworkUuid != n.UUID || !uuid.MatchString(svc.NetworkServiceProviderUuid) || seen[kind] {
			return c.Conflict
		}
		seen[kind] = true
	}
	if !seen["DHCP"] || !seen["Userdata"] {
		return c.Unsupported
	}
	return c.NoFailure
}

// The embedded and filtered pools must agree. Never treat a partially
// visible pool list as evidence that a frontend address is excluded.
func (n endpointL3) inventory(rows []endpointRange) (frontend.Network, c.Reason) {
	embedded := make(map[string]endpointRange, len(n.IPRanges))
	for _, r := range n.IPRanges {
		embedded[r.UUID] = r
	}
	actual := make(map[string]endpointRange, len(rows))
	out := frontend.Network{Type: n.Type, DHCP: true, Userdata: true}
	for _, r := range rows {
		if r.L3NetworkUUID != n.UUID {
			return frontend.Network{}, c.ScopeMismatch
		}
		prefix, err := netip.ParsePrefix(r.NetworkCIDR)
		mask, maskErr := netip.ParseAddr(r.Netmask)
		if !uuid.MatchString(r.UUID) || r.IPVersion != 4 || err != nil || !prefix.Addr().Is4() ||
			prefix != prefix.Masked() || r.PrefixLen != prefix.Bits() || maskErr != nil || !mask.Is4() ||
			!bytes.Equal(mask.AsSlice(), net.CIDRMask(prefix.Bits(), 32)) {
			return frontend.Network{}, c.InvalidResponse
		}
		actual[r.UUID] = r
		out.Ranges = append(out.Ranges, network.Range{NetworkID: n.UUID, CIDR: r.NetworkCIDR, Start: r.StartIP, End: r.EndIP, Gateway: r.Gateway})
	}
	if len(rows) == 0 || len(rows) != len(actual) || len(n.IPRanges) != len(embedded) || !maps.Equal(embedded, actual) {
		return frontend.Network{}, c.Conflict
	}
	return out, c.NoFailure
}
