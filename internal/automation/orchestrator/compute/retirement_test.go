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

package compute

import (
	"context"
	"testing"
	"time"

	g "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

func TestRetirementRecheckAfterGatewayActivation(t *testing.T) {
	const lost = "lost result"
	const patch = "unconfirmed patch"
	for _, scenario := range []string{lost, "crossed root", "gateway busy", patch} {
		t.Run(scenario, func(t *testing.T) {
			scope := c.Scope{Namespace: "team", Platform: c.Cloud, ConnectionID: "connection", Project: "tenant"}
			op := c.Operation{Binding: c.Binding{Scope: scope, ClusterUID: "workload", MachineUID: "object", VMUUID: "instance"}, Action: c.Create, ID: "create"}
			s := &session{route: reg.Route{Cancel: true, Scope: scope, RequestUID: "target", InfrastructureUID: "infrastructure", ImageID: "boot", NetworkID: "lan", MaxBootstrapBytes: 64}, verify: func(context.Context, g.Action) bool { return true }}
			s.record.State = vm.Claimed
			s.record.Intent.Operation = op
			s.record.Parameters.NetworkID, s.record.Parameters.ImageID, s.record.ConnectionSecret = s.route.NetworkID, s.route.ImageID, "login"
			target := c.RecycleTarget{Binding: op.Binding, RootVolumeUUID: "volume", ImageID: s.route.ImageID, State: c.Present}
			retire := vm.RetireOperation(op)
			permits := make([]g.Permit, 0, 2)
			for _, action := range []g.Action{g.ReadOriginal, g.RetireVM} {
				t := g.Target{Action: action, RequestUID: s.route.RequestUID, InfrastructureUID: s.route.InfrastructureUID, Create: op, OperationID: retire.ID, RootUUID: target.RootVolumeUUID}
				if action == g.ReadOriginal {
					t.ReadOf = g.RetireVM
				}
				permits = append(permits, g.Permit{Authorization: g.Authorization{Target: t, Capabilities: c.Allowed, ValidUntil: time.Now().Add(time.Minute)}, PayloadSHA256: g.Command{Target: t}.Digest()})
			}
			s.permits = func(context.Context) ([]g.Permit, error) { return permits, nil }
			claims, writes, inspected, loans := 0, 0, 0, 0
			s.execute = func(ctx context.Context, q g.Command) (g.Result, error) {
				if q.Target.Action == g.ReadOriginal {
					copyOfTarget := target
					if _, ok := ctx.Value(retiringTarget{}).(c.RecycleTarget); ok {
						inspected++
						if scenario == "crossed root" {
							copyOfTarget.RootVolumeUUID = "replacement"
						}
					}
					return g.Result{Outcome: c.Completed, Recycle: &copyOfTarget}, nil
				}
				loans++
				if claims != 0 {
					t.Fatal("controller claim before authorization")
				}
				if scenario == "gateway busy" {
					return g.Result{}, g.ErrDenied
				}
				if vm.ClaimRetirement(ctx, retire) == c.Allowed {
					writes++
					if vm.ClaimRetirement(ctx, retire) == c.Allowed {
						t.Fatal("second claim")
					}
				}
				return g.Result{}, g.ErrUncertain
			}
			authorize := func(_ context.Context, req identity.Request) (identity.Registration, error) {
				return identity.Registration{Tenant: "tenant", Scope: scope, Credential: req.ConnectionSecret, Endpoint: "http://10.0.1.2:8080", AllowInsecureHTTP: true, VersionVerified: true}, nil
			}
			pool, e := identity.NewRoutedPool(authorize, func(ctx context.Context, _ identity.Request, dispatch func(context.Context, c.Compute)) error {
				return s.lend(ctx, dispatch)
			}, nil, time.Second)
			if e != nil {
				t.Fatal(e)
			}
			var saved *vm.RetireClaim
			service := vm.Retirement{Sessions: pool, Authorize: func(context.Context, c.Binding) c.Decision { return c.Allowed }, Claim: func(_ context.Context, claim vm.RetireClaim) c.Decision {
				claims++
				if inspected != 1 || claim.Operation != retire || claim.RootVolumeUUID != target.RootVolumeUUID {
					t.Fatal("claim without matching inspection")
				}
				saved = &claim
				if scenario == patch {
					return c.Unverified
				}
				return c.Allowed
			}}
			service.Retire(t.Context(), s.record, nil, "")
			if saved != nil {
				service.Retire(t.Context(), s.record, saved, "")
			}
			if loans != 1 || (claims == 1) != (scenario == patch || scenario == lost) || (writes == 1) != (scenario == lost) {
				t.Fatalf("loans=%d claims=%d writes=%d", loans, claims, writes)
			}
		})
	}
}
