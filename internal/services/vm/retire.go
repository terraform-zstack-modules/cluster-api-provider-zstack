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

package vm

import (
	"context"
	"sync/atomic"

	"sigs.k8s.io/controller-runtime/pkg/client"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
)

// RetireClaim is immutable once committed. It covers loss of a DELETE
// acknowledgement or process failure at any point after the CAS.
type RetireClaim struct {
	Operation      c.Operation
	RootVolumeUUID string
}

type Retirement struct {
	Sessions  *identity.Pool
	Authorize func(context.Context, c.Binding) c.Decision
	Claim     func(context.Context, RetireClaim) c.Decision
}

type RetireResult struct {
	Reason   string
	TaskID   string
	Recycled bool
}

const (
	RetireDenied   = "RetirementDenied"
	RetireConflict = "RetirementConflict"
	RetirePending  = "WaitingForRecycle"
)

type claimContext struct{}

// ClaimRetirement runs synchronously in the lifecycle adapter, after its
// last owner check. Never store a per-machine callback in a pooled session.
func ClaimRetirement(ctx context.Context, op c.Operation) c.Decision {
	claim, ok := ctx.Value(claimContext{}).(func(context.Context, c.Operation) c.Decision)
	if !ok || ctx.Err() != nil {
		return c.Denied
	}
	return claim(ctx, op)
}

// RetireOperation uses an action-specific correlation ID derived from an
// immutable creation intent. Neither a task receipt nor status can arm a write.
func RetireOperation(create c.Operation) c.Operation {
	return c.Operation{Binding: create.Binding, ID: "retire-" + create.ID, Action: c.Retire}
}

// Retire never consumes a Prepared/Rejected create as permission to destroy.
// Claimed creation with no positive platform evidence remains unresolved.
func (r Retirement) Retire(ctx context.Context, create CreateRecord, claim *RetireClaim, createTask string) RetireResult {
	b := create.Intent.Operation.Binding
	if create.State != Claimed || create.Intent.Operation.Check(b.Scope, c.Create) != c.NoFailure ||
		!validName(create.ConnectionSecret) || create.Parameters.NetworkID == "" || create.Parameters.ImageID == "" ||
		(claim != nil && (claim.Operation != RetireOperation(create.Intent.Operation) || claim.RootVolumeUUID == "")) {
		return RetireResult{Reason: RetireConflict}
	}
	if r.Sessions == nil || r.Authorize == nil || r.Authorize(ctx, b) != c.Allowed {
		return RetireResult{Reason: RetireDenied}
	}
	req := identity.Request{Namespace: b.Scope.Namespace, Platform: b.Scope.Platform, Project: b.Scope.Project, NetworkID: create.Parameters.NetworkID,
		ConnectionSecret: client.ObjectKey{Namespace: b.Scope.Namespace, Name: create.ConnectionSecret}, Bound: &b.Scope}
	result := RetireResult{Reason: RetireDenied}
	err := r.Sessions.WithSession(ctx, req, func(ctx context.Context, compute c.Compute) {
		result = r.observe(ctx, compute, create, claim, createTask)
	})
	if err != nil {
		return RetireResult{Reason: "RetirementSessionUnavailable"}
	}
	return result
}

func (r Retirement) observe(ctx context.Context, compute c.Compute, create CreateRecord, claim *RetireClaim, createTask string) RetireResult {
	recycler, ok := compute.(c.Recycler)
	op := create.Intent.Operation
	b := op.Binding
	caps, reason := compute.Capabilities(ctx, b.Scope, create.Parameters.NetworkID)
	if !ok || reason != c.NoFailure || caps.Scope != b.Scope || caps.NetworkID != create.Parameters.NetworkID ||
		caps.Permissions[c.OperationRead] != c.Allowed || caps.Permissions[c.VMRetire] != c.Allowed {
		return RetireResult{Reason: RetireDenied}
	}
	if claim == nil && createTask != "" && !canInspectCreate(ctx, compute, op, createTask, caps.TaskQuery) {
		return RetireResult{Reason: "WaitingForCreateTask"}
	}
	target, reason := recycler.InspectRetirement(ctx, b)
	if reason != c.NoFailure {
		switch reason {
		case c.NotFound, c.Unsupported:
			if claim != nil {
				return RetireResult{Reason: RetirePending}
			}
			return RetireResult{Reason: "WaitingForCreateEvidence"}
		case c.Conflict, c.ScopeMismatch:
			return RetireResult{Reason: RetireConflict}
		default:
			return RetireResult{Reason: "RecycleInventoryUnavailable"}
		}
	}
	expected := RetireClaim{Operation: RetireOperation(op), RootVolumeUUID: target.RootVolumeUUID}
	if target.Binding != b || target.ImageID != create.Parameters.ImageID || target.RootVolumeUUID == "" || claim != nil && *claim != expected {
		return RetireResult{Reason: RetireConflict}
	}
	if ctx.Err() != nil || r.Authorize(ctx, b) != c.Allowed {
		return RetireResult{Reason: RetireDenied}
	}
	switch target.State {
	case c.InRecycleBin:
		return RetireResult{Reason: "Recycled", Recycled: true}
	case c.Present:
		if claim != nil {
			return RetireResult{Reason: RetirePending}
		}
		return r.submit(ctx, recycler, expected, target)
	default:
		return RetireResult{Reason: RetireConflict}
	}
}

// Cloud has no detached poll. ZSvirt keeps the original job ID in status
// even after task.Observe recovered the VM by binding. An expired job only
// permits the normal ownership and root checks, never a write by itself.
func canInspectCreate(ctx context.Context, compute c.Compute, op c.Operation, id string, query c.Decision) bool {
	zsvirt := op.Binding.Scope.Platform == c.ZSvirt
	if query != c.Allowed {
		return op.Binding.Scope.Platform == c.Cloud
	}
	if zsvirt && id != op.ID {
		return false
	}
	receipt := compute.QueryTask(ctx, op, id)
	if receipt.Outcome() == c.Completed {
		return receipt.TaskID() == "" || receipt.TaskID() == id
	}
	return zsvirt && receipt.TaskID() == id && receipt.Outcome() == c.Unknown && receipt.Reason() == c.NotFound
}

func (r Retirement) submit(ctx context.Context, recycler c.Recycler, want RetireClaim, target c.RecycleTarget) RetireResult {
	var once atomic.Bool
	gate := func(ctx context.Context, op c.Operation) c.Decision {
		if op != want.Operation || r.Claim == nil || !once.CompareAndSwap(false, true) {
			return c.Denied
		}
		// Recheck the exact inventory on this loan. Re-entering WithSession here
		// would deadlock the same tenant's session lock.
		latest, reason := recycler.InspectRetirement(ctx, op.Binding)
		if reason != c.NoFailure || latest != target || r.Authorize(ctx, op.Binding) != c.Allowed {
			return c.Denied
		}
		return r.Claim(ctx, want)
	}
	receipt := recycler.RetireVM(context.WithValue(ctx, claimContext{}, gate), want.Operation)
	if receipt.Outcome() == c.Rejected {
		return RetireResult{Reason: RetireDenied}
	}
	// Even synchronous success needs a fresh, independent VM and root read.
	return RetireResult{Reason: RetirePending, TaskID: receipt.TaskID()}
}
