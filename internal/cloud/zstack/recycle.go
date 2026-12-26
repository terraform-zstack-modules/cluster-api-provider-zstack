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

	"github.com/zstackio/zstack-sdk-go-v2/pkg/view"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

var _ c.Recycler = (*networkSession)(nil)

// Narrow read projection. In particular the SDK bool for isShareable would
// silently treat a missing value as false. Retain no user data or tag bodies.
type recycleInventory struct {
	UUID    string `json:"uuid"`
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
	if v.UUID != b.VMUUID || v.blocked() || !uuid.MatchString(v.Root) || len(v.Volumes) != 1 {
		return c.RecycleTarget{}, c.Conflict
	}
	root := v.Volumes[0]
	if root.UUID != v.Root || root.VM != v.UUID || root.Type != "Root" || root.Shared == nil || *root.Shared || root.blocked() ||
		!uuid.MatchString(root.Image) || root.State != "Enabled" {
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

// InspectRetirement deliberately bypasses only the live first-host IP check.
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
	refs, reason := query[view.AccountResourceRefInventoryView](ctx, l.session, "accounts/resources/refs", "resourceUuid="+id)
	if reason != c.NoFailure {
		return reason
	}
	if len(refs) != 1 || refs[0].ResourceUuid != id || refs[0].ResourceType != kind || refs[0].AccountUuid != l.account {
		return c.Conflict
	}
	tags, reason := query[view.UserTagInventoryView](ctx, l.session, "user-tags", "resourceUuid="+id)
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
