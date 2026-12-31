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
	"time"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
)

// GatewayAPIs returns a fresh copy of the v2 minimum live permission checks.
func GatewayAPIs(platform c.Platform) map[c.Permission][]string {
	if platform != c.Cloud && platform != c.ZSvirt {
		return nil
	}
	return (grant{Platform: platform}).apis()
}

// Route is a non-secret projection of the live owner-checked registration.
// InfrastructureUID identifies the infrastructure cluster. Machine separately
// binds the infrastructure machine and its CAPI owner.
type Route struct {
	Scope                                                                  c.Scope
	RequestUID, ClusterUID, InfrastructureUID, ImageID, NetworkID, Account string
	Machine                                                                identity.BindingTarget
	MaxBootstrapBytes                                                      int
	Cancel                                                                 bool
}

// ComputeRoute returns a zero projection only for an explicitly registered
// direct path. Failure to identify the owner must not select that path.
func (s Store) ComputeRoute(ctx context.Context, req identity.Request) (Route, error) {
	if _, err := s.Authorize(ctx, req); err != nil {
		return Route{}, identity.ErrAccessDenied
	}
	g, err := s.current(ctx)
	if err != nil {
		return Route{}, identity.ErrAccessDenied
	}
	if g.Evidence.LogScope != CAPZLogs {
		return Route{}, nil
	}
	if g.Evidence.RequestUID == "" || g.Evidence.Access != gatewayAccess {
		return Route{}, identity.ErrAccessDenied
	}
	m, _ := ctx.Value(machineKey{}).(machineClaim)
	return Route{Scope: g.scope(), RequestUID: g.Evidence.RequestUID, ClusterUID: g.ClusterUID, InfrastructureUID: g.InfrastructureUID, Machine: m.Target, Cancel: m.Cancel, ImageID: g.ImageID, NetworkID: g.NetworkID, Account: g.AccountUUID, MaxBootstrapBytes: g.Evidence.MaxBootstrapBytes}, nil
}

// CurrentProjection checks the mounted publication against the independently
// read registration ledger and current CAPZ log evidence.
func (s Store) CurrentProjection(ctx context.Context, revision string) (Projection, error) {
	g, err := s.current(ctx)
	if err != nil || g.Evidence.LogScope != CAPZLogs || stamp(g) != revision || !g.logsVerified(time.Now()) {
		return Projection{}, identity.ErrAccessDenied
	}
	return Projection(g), nil
}

// RecoveryProjection reads only an unexpired, still mounted registration.
// It does not bind a context or authorize a controller to open a session.
func (s Store) RecoveryProjection(uid, infrastructure, revision string) (Projection, error) {
	g, err := s.read(uid)
	if err != nil || g.InfrastructureUID != infrastructure || g.Evidence.LogScope != CAPZLogs || stamp(g) != revision || !g.logsVerified(time.Now()) {
		return Projection{}, identity.ErrAccessDenied
	}
	return Projection(g), nil
}
