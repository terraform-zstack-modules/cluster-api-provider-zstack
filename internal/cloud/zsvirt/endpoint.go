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
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/netip"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/internal/frontend"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
)

type Endpoint = frontend.Endpoint
type EndpointTarget = frontend.Target
type EndpointGrant = frontend.Grant
type EndpointControls = frontend.Controls
type EndpointMember = frontend.Member
type EndpointPlan = frontend.Plan
type EndpointSnapshot = frontend.Snapshot
type EndpointChange = frontend.Change
type EndpointClient = frontend.Client

// NewEndpoint is scoped to the authenticated compute loan. Callers must
// resolve the protected plan and independent listener grant on every pass.
func NewEndpoint(compute c.Compute, controls EndpointControls) *Endpoint {
	inventory, _ := compute.(frontend.Inventory)
	return frontend.New(c.ZSvirt, inventory, controls)
}

func HTTPSHealth(roots *x509.CertPool, cert tls.Certificate) func(context.Context, EndpointTarget, string) c.Reason {
	return frontend.HTTPSHealth(roots, cert)
}

const (
	memberRunning = "Running"
	memberStopped = "Stopped"
)

type endpointVM struct {
	UUID, State string
	VMNics      []struct{ UUID, VMInstanceUUID, L3NetworkUUID, IP, State string }
}

// VerifyMember permits a stopped backend to be detached. The shared
// reconciler additionally requires a live, authenticated API for additions.
func (s *session) VerifyMember(ctx context.Context, k network.Key, m EndpointMember, requireRunning bool) c.Reason {
	b := m.Binding
	if !s.endpointScope(k) || b.Scope != k.Scope || b.ClusterUID != k.ClusterUID {
		return c.ScopeMismatch
	}
	ip, err := netip.ParseAddr(m.Address)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || !validBinding(b) || !uuid.MatchString(m.NICID) {
		return c.InvalidRequest
	}
	if s.caps.Permissions[c.OperationRead] != c.Allowed {
		return c.PermissionDenied
	}
	// Only a protected account and owner lookup can authorize a member.
	instances, reason := s.LookupVM(ctx, b)
	if reason != c.NoFailure {
		return reason
	}
	if len(instances) != 1 || !instances[0].Protected || instances[0].State != c.Present ||
		(requireRunning && !instances[0].Running) || len(instances[0].Addresses) != 1 || instances[0].Addresses[0] != m.Address {
		return c.Conflict
	}
	// Recheck the NIC identity omitted from the portable compute projection.
	vms, reason := query[endpointVM](ctx, s, vmPath, "uuid="+b.VMUUID)
	if reason != c.NoFailure {
		return reason
	}
	expected := memberStopped
	if instances[0].Running {
		expected = memberRunning
	}
	if len(vms) != 1 || vms[0].UUID != b.VMUUID || vms[0].State != expected {
		return c.Conflict
	}
	return vms[0].verifyNIC(k.NetworkID, m)
}

func (vm endpointVM) verifyNIC(networkID string, m EndpointMember) c.Reason {
	matched := false
	for _, nic := range vm.VMNics {
		if nic.L3NetworkUUID != networkID && nic.UUID != m.NICID && nic.IP != m.Address {
			continue
		}
		if matched || nic.L3NetworkUUID != networkID || nic.UUID != m.NICID || nic.VMInstanceUUID != vm.UUID ||
			nic.IP != m.Address || nic.State != "enable" {
			return c.Conflict
		}
		matched = true
	}
	if !matched {
		return c.Conflict
	}
	return c.NoFailure
}

// ResolveMember accepts no candidate NIC or address. Discover one under the
// authenticated session, then verify it again with the protected owner.
func (s *session) ResolveMember(ctx context.Context, k network.Key, op c.Operation, receipt c.Receipt) (EndpointMember, c.Reason) {
	var empty EndpointMember
	b := op.Binding
	if receipt.Outcome() != c.Completed || op.Check(s.scope, c.Create) != c.NoFailure || b.ClusterUID != k.ClusterUID || !validBinding(b) {
		return empty, c.PermissionDenied
	}
	// As in QueryTask, asynchronous jobs are submitted with X-Job-UUID.
	// A direct synchronous response carries no task ID.
	if !validOperation(op) || (receipt.TaskID() != "" && receipt.TaskID() != op.ID) {
		return empty, c.PermissionDenied
	}
	n, r := s.Network(ctx, k)
	if r != c.NoFailure {
		return empty, r
	}
	rows, r := query[endpointVM](ctx, s, vmPath, "uuid="+b.VMUUID)
	if r != c.NoFailure {
		return empty, r
	}
	if len(rows) != 1 || rows[0].UUID != b.VMUUID || rows[0].State != memberRunning {
		return empty, c.Conflict
	}
	m := EndpointMember{Binding: b}
	for _, nic := range rows[0].VMNics {
		if nic.L3NetworkUUID != k.NetworkID {
			continue
		}
		if m.NICID != "" || !uuid.MatchString(nic.UUID) || nic.State != "enable" || nic.VMInstanceUUID != b.VMUUID {
			return empty, c.Conflict
		}
		m.NICID, m.Address = nic.UUID, nic.IP
	}
	if m.NICID == "" || !n.SupportsMember(k, m) {
		return empty, c.Conflict
	}
	if r = s.VerifyMember(ctx, k, m, true); r != c.NoFailure {
		return empty, r
	}
	return m, c.NoFailure
}
