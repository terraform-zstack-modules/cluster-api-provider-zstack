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

	"sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
)

// Directory is supplied by the operator. No request field is ever used as
// a filename or as a token audience. Reload short-lived credentials for
// every pass. Cancellation uses the original site even after actor expiry.
type Directory struct {
	API     client.Client
	Entries []Entry
}

type Entry struct {
	Namespace                               string
	Owner                                   webhook.RequestOwner
	Management                              delivery.ManagementTarget
	CAPath, SubmitTokenPath, ScaleTokenPath string
	Engine                                  Engine
}

func (d Directory) lookup(ctx context.Context, ref approval.Target, generation int64) (Entry, error) {
	var req infra.ZStackClusterRequest
	if d.API == nil || ref.UID == "" || d.API.Get(ctx, ref.Key, &req) != nil || req.UID != ref.UID ||
		(req.DeletionTimestamp != nil) != (generation == 0) || generation != 0 && req.Generation != generation ||
		len(req.Finalizers) != 1 || req.Finalizers[0] != infra.RequestFinalizer {
		return Entry{}, errChanged
	}
	owner, err := webhook.ReadRequestOwner(&req)
	if err != nil {
		return Entry{}, errChanged
	}
	var found *Entry
	for i := range d.Entries {
		row := &d.Entries[i]
		if row.Namespace != ref.Key.Namespace || row.Owner != owner {
			continue
		}
		if found != nil {
			return Entry{}, errChanged
		}
		found = row
	}
	if found == nil {
		return Entry{}, errChanged
	}
	return *found, nil
}

func (d Directory) Cancel(ctx context.Context, ref approval.Target) (Progress, error) {
	row, err := d.lookup(ctx, ref, 0)
	if err != nil {
		return Progress{}, err
	}
	return row.Engine.Cancel(ctx, ref)
}

func (d Directory) Advance(ctx context.Context, ref approval.Target, generation int64) (Progress, error) {
	row, err := d.lookup(ctx, ref, generation)
	if err != nil || generation < 1 || row.Owner.Principal == row.Engine.Pool.Principal || row.Engine.Pool.PrincipalUID == "" ||
		row.SubmitTokenPath == row.ScaleTokenPath || row.Management.SystemUID == "" {
		return Progress{}, errChanged
	}
	actor, err := row.Management.Connect(ctx, row.CAPath, row.SubmitTokenPath)
	if err != nil {
		return Progress{}, errChanged
	}
	scale, err := row.Management.Connect(ctx, row.CAPath, row.ScaleTokenPath)
	if err != nil {
		return Progress{}, errChanged
	}
	row.Engine.Pool.Registration.Actor = actor
	row.Engine.Pool.Actor = scale
	return row.Engine.Advance(ctx, ref, generation)
}
