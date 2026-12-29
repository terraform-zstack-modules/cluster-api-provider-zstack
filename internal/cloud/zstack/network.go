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
	"net/http"
	"net/netip"

	"github.com/zstackio/zstack-sdk-go-v2/pkg/view"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
)

type networkSession struct {
	*lifecycle
	reservations network.Resolve
}

var _ network.Checker = (*networkSession)(nil)
var _ c.Retirer = (*networkSession)(nil)

// NewNetworkOpen enables v0.1 managed first-host reservations alongside the
// existing compute and retirement contracts. Only the trusted resolver, never
// a caller-provided endpoint or a previous status, may authorize a static IP.
func NewNetworkOpen(resolve Resolve, retirement Retirement, reservations network.Resolve) identity.Open {
	open := NewLifecycleOpen(resolve, retirement)
	return func(ctx context.Context, reg identity.Registration, client *http.Client, credentials identity.Credentials) (identity.Session, error) {
		login, err := open(ctx, reg, client, credentials)
		if err != nil {
			return login, err
		}
		return &networkSession{lifecycle: login.(*lifecycle), reservations: reservations}, nil
	}
}

func (s *networkSession) networkAccess(key network.Key) c.Reason {
	if s.id == "" || key.Scope != s.scope || key.Scope != s.caps.Scope || key.NetworkID != s.caps.NetworkID ||
		!uuid.MatchString(key.NetworkID) || !uid.MatchString(key.ClusterUID) {
		return c.ScopeMismatch
	}
	if s.caps.Network != c.Allowed || s.caps.BootstrapDelivery != c.Allowed || s.caps.MaxBootstrapBytes <= 0 {
		return c.Unsupported
	}
	for _, grant := range grants {
		if s.caps.Permissions[grant] != c.Allowed {
			return c.PermissionUnknown
		}
	}
	return c.NoFailure
}

func (s *networkSession) Ranges(ctx context.Context, key network.Key) ([]network.Range, c.Reason) {
	if reason := s.networkAccess(key); reason != c.NoFailure {
		return nil, reason
	}
	data, reason := query[view.IpRangeInventoryView](ctx, s.session, "l3-networks/ip-ranges", "l3NetworkUuid="+key.NetworkID)
	if reason != c.NoFailure {
		return nil, reason
	}
	ranges := make([]network.Range, 0, len(data))
	for _, r := range data {
		if r.L3NetworkUuid != key.NetworkID {
			return nil, c.ScopeMismatch
		}
		if r.IpVersion != 4 {
			continue
		}
		ranges = append(ranges, network.Range{NetworkID: r.L3NetworkUuid, CIDR: r.NetworkCidr, Start: r.StartIp, End: r.EndIp, Gateway: r.Gateway})
	}
	return ranges, c.NoFailure
}

func (s *networkSession) Available(ctx context.Context, key network.Key, host netip.Addr) (bool, c.Reason) {
	if reason := s.networkAccess(key); reason != c.NoFailure {
		return false, reason
	}
	if !host.Is4() || !host.IsGlobalUnicast() {
		return false, c.InvalidRequest
	}
	// SDK CheckIpAvailability. Preserve missing evidence separately from false.
	var result struct{ Available *bool }
	path := "l3-networks/" + key.NetworkID + "/ip/" + host.String() + "/availability"
	if reason := s.call(ctx, http.MethodGet, path, nil, &result); reason != c.NoFailure {
		return false, reason
	}
	if result.Available == nil {
		return false, c.InvalidResponse
	}
	return *result.Available, c.NoFailure
}

func (s *networkSession) reservation(ctx context.Context, key network.Key) (network.Reservation, c.Reason) {
	if reason := s.networkAccess(key); reason != c.NoFailure {
		return network.Reservation{}, reason
	}
	if s.reservations == nil {
		return network.Reservation{}, c.PermissionUnknown
	}
	r, reason := s.reservations(ctx, key)
	if reason != c.NoFailure {
		return network.Reservation{}, reason
	}
	if r.Key != key {
		return network.Reservation{}, c.ScopeMismatch
	}
	return r, c.NoFailure
}

func (s *networkSession) Preflight(ctx context.Context, key network.Key) network.Result {
	r, reason := s.reservation(ctx, key)
	if reason != c.NoFailure {
		return network.Result{Field: "network.id", Reason: "ReservationUnavailable", Failure: reason,
			Recheck: reason == c.Timeout || reason == c.TransportFailure || reason == c.RateLimited}
	}
	return network.Preflight(ctx, observingReader{s, r.FirstCreate}, key, r)
}

func (s *networkSession) CreateVM(ctx context.Context, req c.CreateRequest) c.Receipt {
	if reason := s.caps.CheckCreate(req); reason != c.NoFailure {
		return c.NewReceipt(c.Rejected, "", reason)
	}
	b := req.Operation.Binding
	key := network.Key{Scope: b.Scope, ClusterUID: b.ClusterUID, NetworkID: req.NetworkID}
	r, reason := s.reservation(ctx, key)
	if reason != c.NoFailure {
		return notSubmitted(reason)
	}
	if r.FirstCreate.Check(s.scope, c.Create) != c.NoFailure || r.FirstCreate.Binding.ClusterUID != b.ClusterUID {
		return notSubmitted(c.PermissionUnknown)
	}
	if req.FixedIP == "" {
		if r.FirstCreate.Binding.MachineUID == b.MachineUID {
			return notSubmitted(c.InvalidRequest)
		}
		return s.session.CreateVM(ctx, req)
	}
	if req.Operation != r.FirstCreate || req.FixedIP != r.Endpoint.Host {
		return notSubmitted(c.PermissionDenied)
	}
	if result := network.Preflight(ctx, s, key, r); !result.Ready() {
		return notSubmitted(result.Failure)
	}
	// Re-confirm the same protected reservation after the live platform queries.
	current, reason := s.reservation(ctx, key)
	if reason != c.NoFailure {
		return notSubmitted(reason)
	}
	if current != r {
		return notSubmitted(c.Conflict)
	}
	receipt := s.createVM(ctx, req, &r)
	if receipt.Outcome() == c.Completed {
		return s.confirmAddress(ctx, b, r.Endpoint.Host, "")
	}
	return receipt
}

func notSubmitted(reason c.Reason) c.Receipt {
	switch reason {
	case c.Timeout, c.TransportFailure, c.InvalidResponse, c.NotFound:
		return c.NewReceipt(c.Unknown, "", reason)
	default:
		return c.NewReceipt(c.Rejected, "", reason)
	}
}

// QueryTask recovers lost create receipts by protected binding. An address can
// be occupied by the correct VM now, so do not repeat the availability probe.
func (s *networkSession) QueryTask(ctx context.Context, op c.Operation, taskID string) c.Receipt {
	if op.Action != c.Create {
		return s.lifecycle.QueryTask(ctx, op, taskID)
	}
	if reason := op.Check(s.scope, c.Create); reason != c.NoFailure {
		return c.NewReceipt(c.Unknown, "", reason)
	}
	if taskID != "" && !uuid.MatchString(taskID) {
		return c.NewReceipt(c.Unknown, "", c.InvalidRequest)
	}
	key := network.Key{Scope: op.Binding.Scope, ClusterUID: op.Binding.ClusterUID, NetworkID: s.caps.NetworkID}
	r, reason := s.reservation(ctx, key)
	if reason != c.NoFailure {
		return c.NewReceipt(c.Unknown, taskID, reason)
	}
	if r.FirstCreate.Check(s.scope, c.Create) != c.NoFailure || r.FirstCreate.Binding.ClusterUID != op.Binding.ClusterUID {
		return c.NewReceipt(c.Unknown, taskID, c.PermissionUnknown)
	}
	if r.FirstCreate.Binding.MachineUID != op.Binding.MachineUID {
		return s.lifecycle.QueryTask(ctx, op, taskID)
	}
	if r.FirstCreate != op || r.Endpoint.Host == "" {
		return c.NewReceipt(c.Unknown, taskID, c.Conflict)
	}
	return s.confirmAddress(ctx, op.Binding, r.Endpoint.Host, taskID)
}

func (s *networkSession) confirmAddress(ctx context.Context, b c.Binding, ip, taskID string) c.Receipt {
	instances, reason := s.session.LookupVM(ctx, b)
	if reason != c.NoFailure {
		return c.NewReceipt(c.Unknown, taskID, reason)
	}
	if !matchesAddress(instances, ip) {
		return c.NewReceipt(c.Unknown, taskID, c.Conflict)
	}
	return c.NewReceipt(c.Completed, taskID, c.NoFailure)
}

// Only a read-only reconciliation may accept an already attached IP. The
// submission path uses the strict availability check even for this same VM.
type observingReader struct {
	*networkSession
	first c.Operation
}

func (r observingReader) Available(ctx context.Context, key network.Key, host netip.Addr) (bool, c.Reason) {
	available, reason := r.networkSession.Available(ctx, key, host)
	if reason != c.NoFailure || available || r.first.Check(key.Scope, c.Create) != c.NoFailure || r.first.Binding.ClusterUID != key.ClusterUID {
		return available, reason
	}
	receipt := r.confirmAddress(ctx, r.first.Binding, host.String(), "")
	if receipt.Outcome() == c.Completed {
		return true, c.NoFailure
	}
	switch receipt.Reason() {
	case c.NotFound, c.Conflict:
		return false, c.NoFailure
	default:
		return false, receipt.Reason()
	}
}

// LookupVM also covers observers with no detached task support. Verify the
// live first host by protected binding and its actual management-facing NIC.
// Do not suppress recycle or terminal removal evidence when an IP is released.
func (s *networkSession) LookupVM(ctx context.Context, b c.Binding) ([]c.Instance, c.Reason) {
	instances, reason := s.lifecycle.LookupVM(ctx, b)
	if reason != c.NoFailure || len(instances) != 1 || instances[0].State != c.Present {
		return instances, reason
	}
	key := network.Key{Scope: b.Scope, ClusterUID: b.ClusterUID, NetworkID: s.caps.NetworkID}
	r, reason := s.reservation(ctx, key)
	if reason != c.NoFailure {
		return nil, reason
	}
	if r.FirstCreate.Check(s.scope, c.Create) != c.NoFailure || r.FirstCreate.Binding.ClusterUID != b.ClusterUID {
		return nil, c.PermissionUnknown
	}
	if r.FirstCreate.Binding.MachineUID != b.MachineUID {
		return instances, c.NoFailure
	}
	if r.FirstCreate.Binding != b || !matchesAddress(instances, r.Endpoint.Host) {
		return nil, c.Conflict
	}
	return instances, c.NoFailure
}

func matchesAddress(instances []c.Instance, ip string) bool {
	return len(instances) == 1 && instances[0].Protected && instances[0].State == c.Present &&
		len(instances[0].Addresses) == 1 && instances[0].Addresses[0] == ip
}
