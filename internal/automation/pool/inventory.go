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

package pool

import (
	"context"
	"time"

	"k8s.io/apimachinery/pkg/types"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

// Subject fixes the protected owner chain, not just the request name.
type Subject struct {
	Target                                 approval.Target
	ClusterUID, InfrastructureUID, PoolUID types.UID
	Scope                                  c.Scope
}

type Member struct {
	MachineUID             types.UID
	VMUUID, RootVolumeUUID string
}

type Released struct {
	Member
	MachineGone bool
	VM, Root    c.InstanceState
}

// Query describes the exact management read whose platform evidence is needed.
type Query struct {
	Subject
	Generation      int64
	ResourceVersion string
}

// Inventory must be independently resolved from protected Machine bindings and
// retirement receipts. A missing VM in a list is not a retirement receipt.
type Inventory struct {
	Query
	ObservedAt time.Time
	Active     []Member
	Retired    []Released
}

type Inspect func(context.Context, Query, []Member) (Inventory, error)

func released(s c.InstanceState) bool { return s == c.InRecycleBin || s == c.ConfirmedRemoved }

func unique(members []Member) bool {
	seen := map[string]bool{}
	for _, m := range members {
		for _, id := range []string{string(m.MachineUID), m.VMUUID, m.RootVolumeUUID} {
			if id == "" || seen[id] {
				return false
			}
			seen[id] = true
		}
	}
	return true
}

func (o Inventory) accounts(original []Member) bool {
	if len(original) == 0 {
		return len(o.Retired) == 0
	}
	if len(original) != len(o.Active)+len(o.Retired) {
		return false
	}
	remaining := make(map[Member]bool, len(original))
	for _, m := range original {
		remaining[m] = true
	}
	for _, m := range o.Active {
		delete(remaining, m)
	}
	for _, r := range o.Retired {
		if !remaining[r.Member] || !r.MachineGone || !released(r.VM) || !released(r.Root) {
			return false
		}
		delete(remaining, r.Member)
	}
	return len(remaining) == 0
}

func (r run) inventory(ctx context.Context, rv string, count int32, original []Member) ([]Member, error) {
	q := Query{r.owner, r.generation, rv}
	start := time.Now()
	o, err := r.inspect(ctx, q, append([]Member(nil), original...))
	if err != nil || o.Query != q || o.ObservedAt.Before(start) || o.ObservedAt.After(time.Now()) ||
		int64(len(o.Active)) != int64(count) || !unique(o.Active) || !o.accounts(original) {
		return nil, ErrEvidence
	}
	return o.Active, nil
}
