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
	"strings"

	"github.com/zstackio/zstack-sdk-go-v2/pkg/param"
	"github.com/zstackio/zstack-sdk-go-v2/pkg/view"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
)

// Retirement supplies VM-service decisions that cannot be inferred from login
// permissions or platform visibility. Neither callback may issue cloud writes.
type Retirement struct {
	// Claim must check the exact authorized operation, approved recycle/volume
	// policy and absence of pending creation. Only the winner of a durable
	// compare-and-set on the binding returns Allowed. An already claimed or
	// uncertain submission returns Unverified, even across logins and restarts.
	Claim func(context.Context, c.Operation) c.Decision

	// Removal reads a protected record linking this immutable binding to an
	// independently verified final removal request. Optional: without it an
	// absent VM stays invisible, even after successful policy-based destruction.
	Removal func(context.Context, c.Binding) (RemovalRecord, bool)
}

type RemovalRecord struct {
	Binding     c.Binding
	AccountUUID string
	RequestUUID string
	// Exact release-specific final removal API name, not the destroy API.
	APIName string
}

type lifecycle struct {
	*session
	controls Retirement
}

var _ c.Retirer = (*lifecycle)(nil)

// NewLifecycleOpen enables contracts.Retirer on the compute client lent by
// identity.Pool.WithSession. A missing claim callback disables all destruction.
func NewLifecycleOpen(resolve Resolve, controls Retirement) identity.Open {
	open := NewOpen(resolve)
	return func(ctx context.Context, reg identity.Registration, client *http.Client, credentials identity.Credentials) (identity.Session, error) {
		login, err := open(ctx, reg, client, credentials)
		if err != nil {
			// Preserve any session quarantined for logout.
			return login, err
		}
		return &lifecycle{session: login.(*session), controls: controls}, nil
	}
}

// LookupVM preserves the no-candidate result (nil, NotFound) for invisible
// instances. Never treat 404s, missing ownership data, or stale ACLs as proof.
func (l *lifecycle) LookupVM(ctx context.Context, b c.Binding) ([]c.Instance, c.Reason) {
	instances, reason := l.session.LookupVM(ctx, b)
	if reason != c.NotFound || l.controls.Removal == nil {
		return instances, reason
	}
	record, ok := l.controls.Removal(ctx, b)
	if !ok {
		return nil, c.NotFound
	}
	if record.Binding != b || record.AccountUUID != l.account || !uuid.MatchString(record.RequestUUID) {
		return nil, c.Conflict
	}
	if reason = l.verifyRemoval(ctx, record); reason != c.NoFailure {
		return nil, reason
	}
	// A successful empty read is required in addition to the terminal audit.
	// In particular a missing owner reference on a visible VM cannot qualify.
	vms, reason := query[view.VmInstanceInventoryView](ctx, l.session, vmPath, "uuid="+b.VMUUID)
	if reason != c.NoFailure {
		return nil, reason
	}
	if len(vms) != 0 {
		return nil, c.Conflict
	}
	return []c.Instance{{Binding: b, Protected: true, State: c.ConfirmedRemoved}}, c.NoFailure
}

func (l *lifecycle) verifyRemoval(ctx context.Context, record RemovalRecord) c.Reason {
	const finalAction = "APIExpungeVmInstanceMsg"
	if record.APIName != finalAction && !strings.HasSuffix(record.APIName, "."+finalAction) {
		return c.Unsupported
	}
	// QueryAudit is read-only. Restrict fields so no audit payload is requested.
	q := param.NewQueryParam()
	q.AddQ("requestUuid=" + record.RequestUUID).AddQ("resourceUuid=" + record.Binding.VMUUID).Limit(2).ReplyWithCount(true)
	q.Fields([]string{"operatorAccountUuid", "resourceUuid", "resourceType", "requestUuid", "apiName", "success"})
	var result struct {
		Inventories []view.AuditsInventoryView
		Total       int
	}
	reason := l.call(ctx, http.MethodGet, "zwatch/audit-records?"+q.Encode(), nil, &result)
	if reason != c.NoFailure {
		return reason
	}
	if result.Total != 1 || len(result.Inventories) != 1 {
		return c.NotFound
	}
	row := result.Inventories[0]
	if !row.Success || row.OperatorAccountUuid != l.account || row.ResourceUuid != record.Binding.VMUUID ||
		row.ResourceType != vmType || row.ApiName != record.APIName || row.RequestUuid != record.RequestUUID {
		return c.Conflict
	}
	return c.NoFailure
}

func (l *lifecycle) QueryTask(ctx context.Context, op c.Operation, taskID string) c.Receipt {
	if op.Action != c.Retire {
		return l.session.QueryTask(ctx, op, taskID)
	}
	if reason := op.Check(l.scope, c.Retire); reason != c.NoFailure {
		return c.NewReceipt(c.Unknown, "", reason)
	}
	if taskID != "" && !uuid.MatchString(taskID) {
		return c.NewReceipt(c.Unknown, "", c.InvalidRequest)
	}
	_, receipt := l.observeRetirement(ctx, op.Binding, taskID)
	return receipt
}

// A live target is not a receipt. Only RetireVM can proceed from that state,
// after winning the protected claim. Observers cannot trigger another write.
func (l *lifecycle) observeRetirement(ctx context.Context, b c.Binding, taskID string) (bool, c.Receipt) {
	instances, reason := l.LookupVM(ctx, b)
	if reason != c.NoFailure {
		return false, c.NewReceipt(c.Unknown, taskID, reason)
	}
	if len(instances) != 1 || instances[0].Binding != b || !instances[0].Protected {
		return false, c.NewReceipt(c.Unknown, taskID, c.Conflict)
	}
	switch instances[0].State {
	case c.InRecycleBin, c.ConfirmedRemoved:
		return false, c.NewReceipt(c.Completed, taskID, c.NoFailure)
	case c.Present:
		return true, c.NewReceipt(c.Unknown, taskID, c.Unsupported)
	default:
		return false, c.NewReceipt(c.Unknown, taskID, c.NotFound)
	}
}

func (l *lifecycle) RetireVM(ctx context.Context, op c.Operation) c.Receipt {
	if reason := op.Check(l.scope, c.Retire); reason != c.NoFailure {
		return c.NewReceipt(c.Rejected, "", reason)
	}
	if l.caps.Scope != l.scope || l.caps.Permissions[c.VMRetire] != c.Allowed || l.caps.Permissions[c.OperationRead] != c.Allowed {
		return c.NewReceipt(c.Rejected, "", c.PermissionUnknown)
	}
	live, observed := l.observeRetirement(ctx, op.Binding, "")
	if !live {
		return observed
	}
	if l.controls.Claim == nil {
		return c.NewReceipt(c.Rejected, "", c.PermissionUnknown)
	}
	switch l.controls.Claim(ctx, op) {
	case c.Allowed:
	case c.Denied:
		return c.NewReceipt(c.Rejected, "", c.PermissionDenied)
	default:
		return c.NewReceipt(c.Unknown, "", c.Conflict)
	}
	return l.destroy(ctx, op.Binding)
}

func (l *lifecycle) destroy(ctx context.Context, b c.Binding) c.Receipt {
	// SDK DestroyVmInstance, with no disk parameters or forced deletion mode.
	path := vmPath + "/" + b.VMUUID + "?deleteMode=" + string(param.DeleteModePermissive)
	var result submission
	if reason := l.call(ctx, http.MethodDelete, path, nil, &result); reason != c.NoFailure {
		return c.NewReceipt(c.Unknown, "", reason)
	}
	if result.Location != "" {
		if id := l.jobID(result.Location); id != "" && result.Inventory == nil {
			return c.NewReceipt(c.Accepted, id, c.NoFailure)
		}
		return c.NewReceipt(c.Unknown, "", c.InvalidResponse)
	}
	if result.Inventory != nil && result.Inventory.UUID != b.VMUUID {
		return c.NewReceipt(c.Unknown, "", c.InvalidResponse)
	}
	// Synchronous success alone does not establish the resulting state.
	_, observed := l.observeRetirement(ctx, b, "")
	return observed
}
