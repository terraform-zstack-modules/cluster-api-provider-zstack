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

package retirement

import (
	"context"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

type Gateway interface {
	Execute(context.Context, gateway.Command) (gateway.Result, error)
}

// Confirm issues only ReadOriginal. The manager supplies a decoder for the
// Gateway's Recycle projection. Missing disk evidence cannot be inferred from
// Instance, a task acknowledgement, a missing VM or the requested claim.
func Confirm(ctx context.Context, g Gateway, decode func(gateway.Result) *c.RecycleTarget, b lease.Binding, o Original, claim vm.RetireClaim) (c.RecycleTarget, error) {
	op := o.Create
	if g == nil || decode == nil || b.RequestUID == "" || b.InfrastructureUID == "" || b.ClusterUID == "" || op.Binding.ClusterUID != string(b.ClusterUID) || op.Check(op.Binding.Scope, c.Create) != c.NoFailure || claim.Operation != vm.RetireOperation(op) || o.InfrastructureUID == "" || claim.RootVolumeUUID == "" || claim.RootVolumeUUID == op.Binding.VMUUID || o.ImageID == "" || ctx.Err() != nil {
		return c.RecycleTarget{}, ErrDenied
	}
	target := gateway.Target{RequestUID: string(b.RequestUID), InfrastructureUID: string(b.InfrastructureUID), Action: gateway.ReadOriginal, ReadOf: gateway.RetireVM, Create: op, OperationID: claim.Operation.ID, RootUUID: claim.RootVolumeUUID}
	r, err := g.Execute(ctx, gateway.Command{Target: target})
	if err != nil || ctx.Err() != nil || r.Outcome != c.Completed || r.Reason != c.NoFailure || r.TaskID != "" || r.Instance != nil || r.PlatformCopy != 0 {
		return c.RecycleTarget{}, ErrUnknown
	}
	v := decode(r)
	if v == nil || v.Binding != op.Binding || v.ImageID != o.ImageID || v.RootVolumeUUID != claim.RootVolumeUUID || v.State != c.InRecycleBin {
		return c.RecycleTarget{}, ErrUnknown
	}
	return *v, nil
}
