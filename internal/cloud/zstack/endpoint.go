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

package zstack

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"slices"

	"github.com/zstackio/zstack-sdk-go-v2/pkg/view"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/internal/frontend"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
)

const (
	enabledNetwork = "Enabled"
	runningMember  = "Running"
	stoppedMember  = "Stopped"
)

type Endpoint = frontend.Endpoint
type EndpointControls = frontend.Controls
type EndpointTarget = frontend.Target
type EndpointMember = frontend.Member
type EndpointPlan = frontend.Plan
type EndpointGrant = frontend.Grant
type EndpointClient = frontend.Client
type EndpointSnapshot = frontend.Snapshot
type EndpointChange = frontend.Change

// NewEndpoint must be used within the authenticated session loan. The
// administrator's client is separate from the VM's project credentials.
func NewEndpoint(compute c.Compute, controls EndpointControls) *Endpoint {
	inventory, _ := compute.(frontend.Inventory)
	return frontend.New(c.Cloud, inventory, controls)
}

func HTTPSHealth(roots *x509.CertPool, cert tls.Certificate) func(context.Context, EndpointTarget, string) c.Reason {
	return frontend.HTTPSHealth(roots, cert)
}

// Network checks the current L3, not a pre-existing first-host reservation.
// Require the full list of address ranges to agree with a separate scoped read.
func (s *session) Network(ctx context.Context, key network.Key) (frontend.Network, c.Reason) {
	var result frontend.Network
	reader := networkSession{lifecycle: &lifecycle{session: s}}
	if r := reader.networkAccess(key); r != c.NoFailure {
		return result, r
	}
	if _, r := s.Capabilities(ctx, key.Scope, key.NetworkID); r != c.NoFailure {
		return result, r
	}
	type l3 struct {
		view.L3NetworkInventoryView
		System *bool `json:"system"`
	}
	rows, r := query[l3](ctx, s, "l3-networks", "uuid="+key.NetworkID)
	if r != c.NoFailure {
		return result, r
	}
	if len(rows) != 1 || rows[0].UUID != key.NetworkID {
		return result, c.ScopeMismatch
	}
	row := rows[0]
	if row.State != enabledNetwork || row.IpVersion != 4 || row.System == nil || *row.System || !row.EnableIPAM ||
		row.Type != "L3BasicNetwork" || row.Category != "Private" {
		return result, c.Unsupported
	}
	result.Type = row.Type
	for _, svc := range row.NetworkServices {
		if svc.L3NetworkUuid != key.NetworkID || svc.NetworkServiceProviderUuid == "" {
			return result, c.ScopeMismatch
		}
		switch svc.NetworkServiceType {
		case "DHCP":
			result.DHCP = true
		case "Userdata":
			result.Userdata = true
		}
	}
	result.Ranges, r = reader.Ranges(ctx, key)
	if r != c.NoFailure {
		return frontend.Network{}, r
	}
	if !samePool(row.IpRanges, result.Ranges) {
		return frontend.Network{}, c.Conflict
	}
	return result, c.NoFailure
}

func samePool(embedded []view.IpRangeInventoryView, ranges []network.Range) bool {
	if len(embedded) == 0 || len(embedded) != len(ranges) {
		return false
	}
	seen := make(map[network.Range]bool, len(embedded))
	for _, item := range embedded {
		r := network.Range{NetworkID: item.L3NetworkUuid, CIDR: item.NetworkCidr,
			Start: item.StartIp, End: item.EndIp, Gateway: item.Gateway}
		if item.IpVersion != 4 || seen[r] || !slices.Contains(ranges, r) {
			return false
		}
		seen[r] = true
	}
	return true
}

// VerifyMember rechecks protected project and owner tags as well as the
// exact NIC. A stopped old instance may still need to be detached.
func (s *session) VerifyMember(ctx context.Context, key network.Key, m EndpointMember, requireRunning bool) c.Reason {
	reader := networkSession{lifecycle: &lifecycle{session: s}}
	if r := reader.networkAccess(key); r != c.NoFailure {
		return r
	}
	b := m.Binding
	if b.Scope != key.Scope || b.ClusterUID != key.ClusterUID || !validBinding(b) || !uuid.MatchString(m.NICID) {
		return c.ScopeMismatch
	}
	rows, r := query[view.VmInstanceInventoryView](ctx, s, vmPath, "uuid="+b.VMUUID)
	if r != c.NoFailure {
		return r
	}
	if len(rows) != 1 || rows[0].UUID != b.VMUUID || rows[0].State != runningMember && (requireRunning || rows[0].State != stoppedMember) {
		return c.Conflict
	}
	matched := false
	for _, nic := range rows[0].VmNics {
		if nic.UUID != m.NICID && nic.Ip != m.Address {
			continue
		}
		if matched || nic.UUID != m.NICID || nic.Ip != m.Address || nic.L3NetworkUuid != key.NetworkID ||
			nic.VmInstanceUuid != b.VMUUID || nic.State != "enable" {
			return c.Conflict
		}
		matched = true
	}
	if !matched {
		return c.Conflict
	}
	return s.owner(ctx, b)
}
