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

package orchestrator

import (
	"context"

	"k8s.io/apimachinery/pkg/types"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/registration"
)

// Load resolves an existing publication, never creates one. A nil plan on
// success explicitly means cancellation with a separate read-only grant.
func (s Prepared) Load(ctx context.Context, uid types.UID) (*approval.Plan, lease.Lease, registration.History, error) {
	b, err := s.load(ctx, uid)
	if err != nil {
		return nil, lease.Lease{}, registration.History{}, errChanged
	}
	return b.Plan, b.Lease, b.History, nil
}

func (s Prepared) load(ctx context.Context, uid types.UID) (Binding, error) {
	reg := s.Entry.Engine.Pool.Registration
	ref, err := reg.OriginalTarget(ctx, uid)
	var req infra.ZStackClusterRequest
	if err != nil || s.Access.API.Get(ctx, ref.Key, &req) != nil || req.UID != uid {
		return Binding{}, errChanged
	}
	generation := req.Generation
	if req.DeletionTimestamp != nil {
		generation = 0
	}
	d := Directory{API: s.Access.API, Entries: []Entry{s.Entry}}
	if _, err = d.lookup(ctx, ref, generation); err != nil {
		return Binding{}, errChanged
	}
	h, err := reg.ReadOriginal(ctx, ref)
	if err != nil || h.Revision == "" || h.ClusterUID == "" || h.InfrastructureUID == "" || h.Principal != s.Owner.Principal || h.PrincipalUID != s.Owner.PrincipalUID || h.Binding != s.Binding {
		return Binding{}, errChanged
	}
	var l lease.Lease
	var p *approval.Plan
	if generation == 0 {
		l, err = s.Lease.Retiring(ctx, ref)
	} else {
		p, err = reg.Resolver.Prepare(ctx, ref)
		if err != nil || p.Generation != generation || !reg.CurrentPublication(ctx, string(uid), h.Revision) {
			return Binding{}, errChanged
		}
		l, err = s.Lease.Current(ctx, p)
		if err == nil {
			p, err = reg.Resolver.ForSubmission(ctx, p, l.Approval())
		}
	}
	if err != nil || l.RequestUID != uid || l.ClusterUID != h.ClusterUID || l.InfrastructureUID != h.InfrastructureUID || l.Declaration != h.Declaration || l.Frontend != h.Frontend {
		return Binding{}, errChanged
	}
	return Binding{Plan: p, Lease: l, History: h}, nil
}
