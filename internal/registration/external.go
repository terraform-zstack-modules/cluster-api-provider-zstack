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

package registration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"

	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/zstack"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/zsvirt"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
)

// Never reuse a first-host session for an external address, even during
// replacement of the registration volume. The pool invalidates stale sessions.
func (s Store) cloudProfile(legacy bool) zstack.Resolve {
	return func(ctx context.Context, scope c.Scope, account, id string) zstack.Profile {
		g, err := s.current(ctx)
		if err != nil || g.legacy() != legacy {
			return zstack.Profile{}
		}
		return s.profile(ctx, scope, account, id)
	}
}

func (s Store) virtProfile(ctx context.Context, scope c.Scope, account, id string) zsvirt.Profile {
	g, err := s.current(ctx)
	if err != nil || g.Platform != c.ZSvirt || g.scope() != scope || g.AccountUUID != account || g.NetworkID != id {
		return zsvirt.Profile{}
	}
	return zsvirt.Profile{Scope: scope, AccountUUID: account, NetworkID: id, APIs: g.apis(),
		MaxBootstrapBytes: g.Evidence.MaxBootstrapBytes, ProtectedBindings: g.Evidence.ProtectedBindings}
}

func (g grant) apis() map[c.Permission][]string {
	const header = "org.zstack.header."
	apis := requiredAPIs()
	if g.legacy() {
		return apis
	}
	if g.Platform == c.ZSvirt {
		apis = zsvirt.AccountAPIs()
		apis[c.CatalogUse] = append(apis[c.CatalogUse], header+"network.l3.APIQueryIpRangeMsg")
	} else {
		apis[c.CatalogUse] = slices.DeleteFunc(apis[c.CatalogUse], func(v string) bool { return v == header+"network.l3.APICheckIpAvailabilityMsg" })
	}
	apis[c.OperationRead] = append(apis[c.OperationRead], header+"tag.APIQuerySystemTagMsg")
	apis[c.BootstrapDeliver] = append(apis[c.BootstrapDeliver], header+"tag.APIDeleteTagMsg")
	return apis
}

// Pin stable assignment and backend identities, never credential versions,
// policy revisions or data from the bootstrap Secret.
func (g grant) pin() string {
	f := g.Frontend
	return ExternalID(g.AccountUUID, g.Endpoint, g.Reservation.ID, f.ID, f.Listener, f.Owner, f.Reserved, g.InfrastructureUID)
}

// ExternalID lets the independent approval issuer pin the same stable
// frontend identity as the controller. Compare the full scope separately.
func ExternalID(account, endpoint, reservationID, frontendID, listenerID, owner, reservedCIDR, infrastructureUID string) string {
	fields := []string{account, endpoint, reservationID, frontendID, listenerID, owner, reservedCIDR, infrastructureUID}
	data, _ := json.Marshal(fields)
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

func (g grant) address() zstack.EndpointGrant {
	f, r := g.Frontend, g.Reservation
	t := zstack.EndpointTarget{Key: g.key(), Mode: "ExternalTCP", ServerVersion: g.Evidence.Server, ReservationID: r.ID,
		FrontendID: f.ID, ListenerID: f.Listener, Owner: f.Owner, Address: r.Host, Port: 6443}
	return zstack.EndpointGrant{Target: t, GrantID: f.Grant, ValidUntil: g.ValidUntil, ManagementCIDR: r.ManagementCIDR,
		NodeCIDR: r.NodeCIDR, PodCIDR: r.PodCIDR, ServiceCIDR: r.ServiceCIDR, Reserved: f.Reserved, IPSAN: f.IPSAN,
		Exclusive: r.Exclusive, ManagementRoute: r.RouteVerified, NodeReturnRoute: f.NodeReturnRoute, HealthRoute: f.HealthRoute}
}

// This is part of every session checkout, including machine provisioning.
// The provider neither allocates the listener nor edits its member list.
func (s Store) preflight(ctx context.Context, compute c.Compute) error {
	g, err := s.current(ctx)
	if err != nil {
		return err
	}
	if g.legacy() {
		return nil
	}
	var ep *zstack.Endpoint
	switch g.Platform {
	case c.Cloud:
		ep = zstack.NewEndpoint(compute, zstack.EndpointControls{})
	case c.ZSvirt:
		ep = zsvirt.NewEndpoint(compute, zsvirt.EndpointControls{})
	default:
		return identity.ErrAccessDenied
	}
	if ep.CheckAddress(ctx, g.address()) != c.NoFailure {
		return identity.ErrNetworkUnsupported
	}
	_, err = s.current(ctx)
	return err
}

// External runs within the verified loan, after checking the live L3 ranges.
func (s Store) External(ctx context.Context, k network.Key, endpoint clusterv1.APIEndpoint) (string, c.Decision) {
	g, err := s.current(ctx)
	if err != nil || g.legacy() || k != g.key() || endpoint != g.endpoint() {
		return "", c.Denied
	}
	return g.pin(), c.Allowed
}
