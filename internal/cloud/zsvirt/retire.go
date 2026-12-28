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
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"

	sdk "github.com/terraform-zstack-modules/zsphere-sdk-go/pkg/client"
	"github.com/terraform-zstack-modules/zsphere-sdk-go/pkg/param"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
)

var _ c.Recycler = (*lifecycle)(nil)

// Retirement.Claim must enforce the approved recycle policy and acquire
// the durable, exclusive VM and root-volume claim via vm.ClaimRetirement.
// No claim or an uncertain claim leaves the session read-only for retirement.
type Retirement struct {
	Claim func(context.Context, c.Operation) c.Decision
}

type lifecycle struct {
	*session
	controls Retirement
}

// NewLifecycleOpen adds policy-based retirement to an authenticated loan.
func NewLifecycleOpen(resolve Resolve, controls Retirement) identity.Open {
	open := NewOpen(resolve)
	return func(ctx context.Context, reg identity.Registration, client *http.Client, credentials identity.Credentials) (identity.Session, error) {
		login, err := open(ctx, reg, client, credentials)
		if err != nil {
			return login, err
		}
		return &lifecycle{session: login.(*session), controls: controls}, nil
	}
}

// The service persists "retire-<create UUID>". Derive a stable UUIDv8
// in a separate domain for the SDK without changing that durable intent.
func retireJob(op c.Operation) (c.Operation, bool) {
	create, ok := strings.CutPrefix(op.ID, "retire-")
	if !ok || op.Action != c.Retire || !validBinding(op.Binding) || !uuid.MatchString(create) || create == op.Binding.VMUUID {
		return c.Operation{}, false
	}
	sum := sha256.Sum256([]byte("capz/zsvirt/retire/v1/" + create + "/" + op.Binding.VMUUID))
	sum[6] = sum[6]&0x0f | 0x80
	sum[8] = sum[8]&0x3f | 0x80
	op.ID = hex.EncodeToString(sum[:16])
	return op, op.ID != create && op.ID != op.Binding.VMUUID
}

// Narrow read projection. In particular the SDK bool for isShareable would
// silently treat a missing value as false. Retain no user data or tag bodies.
type recycleInventory struct {
	UUID    string `json:"uuid"`
	Image   string `json:"imageUuid"`
	State   string `json:"state"`
	Root    string `json:"rootVolumeUuid"`
	Volumes []struct {
		UUID   string `json:"uuid"`
		VM     string `json:"vmInstanceUuid"`
		Image  string `json:"rootImageUuid"`
		Type   string `json:"type"`
		State  string `json:"state"`
		Status string `json:"status"`
		Shared *bool  `json:"isShareable"`
		diskProtection
	} `json:"allVolumes"`
	diskProtection
}

type diskProtection struct {
	Protected          bool   `json:"protected"`
	Retain             bool   `json:"retain"`
	DeletionProtection bool   `json:"deletionProtection"`
	DeletionPolicy     string `json:"deletionPolicy"`
}

func (p diskProtection) blocked() bool {
	return p.Protected || p.Retain || p.DeletionProtection || p.DeletionPolicy != "" && p.DeletionPolicy != "Delay"
}

func (v recycleInventory) target(b c.Binding) (c.RecycleTarget, c.Reason) {
	if v.UUID != b.VMUUID || v.Root == v.UUID || v.blocked() || !uuid.MatchString(v.Root) || len(v.Volumes) != 1 {
		return c.RecycleTarget{}, c.Conflict
	}
	root := v.Volumes[0]
	if root.UUID != v.Root || root.VM != v.UUID || root.Type != "Root" || root.Shared == nil || *root.Shared || root.blocked() ||
		v.Image != "" && v.Image != root.Image || !uuid.MatchString(root.Image) || root.State != "Enabled" {
		return c.RecycleTarget{}, c.Conflict
	}
	target := c.RecycleTarget{Binding: b, RootVolumeUUID: v.Root, ImageID: root.Image}
	switch {
	case (v.State == "Running" || v.State == "Stopped") && root.Status == "Ready":
		target.State = c.Present
	case v.State == "Destroyed" && root.Status == "Deleted":
		target.State = c.InRecycleBin
	default:
		return c.RecycleTarget{}, c.Unsupported
	}
	return target, c.NoFailure
}

// InspectRetirement verifies the original project even after the VM loses its NIC.
// Apply stronger ownership checks on both resources, including unambiguous
// owner tags. Unknown additional user tags may carry a retention instruction.
func (l *lifecycle) InspectRetirement(ctx context.Context, b c.Binding) (c.RecycleTarget, c.Reason) {
	if !validBinding(b) || l.scope != b.Scope || l.caps.Scope != b.Scope {
		return c.RecycleTarget{}, c.ScopeMismatch
	}
	if l.caps.Permissions[c.OperationRead] != c.Allowed || l.caps.Permissions[c.VMRetire] != c.Allowed {
		return c.RecycleTarget{}, c.PermissionUnknown
	}
	items, reason := query[recycleInventory](ctx, l.session, vmPath, "uuid="+b.VMUUID)
	if reason != c.NoFailure {
		return c.RecycleTarget{}, reason
	}
	if len(items) == 0 {
		return c.RecycleTarget{}, c.NotFound
	}
	if len(items) != 1 {
		return c.RecycleTarget{}, c.Conflict
	}
	target, reason := items[0].target(b)
	if reason != c.NoFailure {
		return c.RecycleTarget{}, reason
	}
	if reason = l.recycleOwner(ctx, b.VMUUID, vmType, marker(b)); reason != c.NoFailure {
		return c.RecycleTarget{}, reason
	}
	if reason = l.recycleOwner(ctx, target.RootVolumeUUID, "VolumeVO", ""); reason != c.NoFailure {
		return c.RecycleTarget{}, reason
	}
	return target, c.NoFailure
}

func (l *lifecycle) recycleOwner(ctx context.Context, id, kind, tag string) c.Reason {
	refs, reason := query[refRow](ctx, l.session, "accounts/resources/refs", "resourceUuid="+id)
	if reason != c.NoFailure {
		return reason
	}
	if len(refs) != 1 || refs[0].ResourceUuid != id || refs[0].ResourceType != kind || refs[0].AccountUuid != l.account {
		return c.Conflict
	}
	tags, reason := query[tagRow](ctx, l.session, "user-tags", "resourceUuid="+id)
	if reason != c.NoFailure {
		return reason
	}
	if tag == "" && len(tags) == 0 {
		return c.NoFailure
	}
	if tag == "" || len(tags) != 1 || tags[0].ResourceUuid != id || tags[0].ResourceType != kind || tags[0].Tag != tag {
		return c.Conflict
	}
	return c.NoFailure
}

// LookupVM also covers status loss, when task.Observe skips the job entirely.
// A destroyed VM with a live or unknown disk is not a completed retirement.
func (l *lifecycle) LookupVM(ctx context.Context, b c.Binding) ([]c.Instance, c.Reason) {
	instances, reason := l.session.LookupVM(ctx, b)
	if reason != c.NoFailure || len(instances) != 1 || instances[0].State != c.InRecycleBin {
		return instances, reason
	}
	target, reason := l.InspectRetirement(ctx, b)
	if reason == c.Unsupported {
		return nil, c.NotFound
	}
	if reason != c.NoFailure {
		return nil, reason
	}
	if target.State != c.InRecycleBin {
		return nil, c.Conflict
	}
	return instances, c.NoFailure
}

func (l *lifecycle) QueryTask(ctx context.Context, op c.Operation, taskID string) c.Receipt {
	if op.Action != c.Retire {
		return l.session.QueryTask(ctx, op, taskID)
	}
	job, ok := retireJob(op)
	if !ok || job.ID != taskID {
		return c.NewReceipt(c.Rejected, "", c.InvalidRequest)
	}
	receipt := l.session.QueryTask(ctx, job, taskID)
	if receipt.Outcome() != c.Completed && receipt.Reason() != c.NotFound {
		return receipt
	}
	return l.observeRetirement(ctx, job)
}

func (l *lifecycle) observeRetirement(ctx context.Context, job c.Operation) c.Receipt {
	target, reason := l.InspectRetirement(ctx, job.Binding)
	if reason == c.NoFailure && target.State == c.InRecycleBin {
		return c.NewReceipt(c.Completed, job.ID, c.NoFailure)
	}
	if reason == c.NoFailure || reason == c.Unsupported {
		reason = c.NotFound
	}
	return c.NewReceipt(c.Unknown, job.ID, reason)
}

func (l *lifecycle) RetireVM(ctx context.Context, op c.Operation) c.Receipt {
	if reason := op.Check(l.scope, c.Retire); reason != c.NoFailure {
		return c.NewReceipt(c.Rejected, "", reason)
	}
	job, ok := retireJob(op)
	if !ok {
		return c.NewReceipt(c.Rejected, "", c.InvalidRequest)
	}
	target, reason := l.InspectRetirement(ctx, op.Binding)
	if reason != c.NoFailure {
		return c.NewReceipt(c.Unknown, "", reason)
	}
	if target.State == c.InRecycleBin {
		return c.NewReceipt(c.Completed, "", c.NoFailure)
	}
	if target.State != c.Present || l.controls.Claim == nil || ctx.Err() != nil {
		return c.NewReceipt(c.Rejected, "", c.PermissionUnknown)
	}
	switch l.controls.Claim(ctx, op) {
	case c.Allowed:
	case c.Denied:
		return c.NewReceipt(c.Rejected, "", c.PermissionDenied)
	default:
		return c.NewReceipt(c.Unknown, job.ID, c.Conflict)
	}
	loc, event, err := l.sdk.SubmitDestroyVmInstance(sdk.WithJobUUID(ctx, job.ID), op.Binding.VMUUID, param.DeleteModePermissive)
	if err != nil {
		return uncertain(job.ID, err)
	}
	if event == nil {
		return c.Unconfirmed(job.ID, nil)
	}
	result := classify(job, event.String(), loc != "", job.ID)
	if result.Outcome() != c.Completed {
		return result
	}
	return l.observeRetirement(ctx, job)
}
