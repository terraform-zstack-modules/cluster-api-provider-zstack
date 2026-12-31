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

package guest

import (
	"context"
	"time"

	"k8s.io/apimachinery/pkg/types"

	nv "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/nodeverify"
)

// RecheckCancellation repeats the live checks after CAPI has accepted a
// handoff. It can neither publish evidence nor turn old files into a grant.
func (r Controller) RecheckCancellation(ctx context.Context, t nv.Target, system types.UID, task string) bool {
	f, err := r.resolve(ctx, t)
	if err != nil {
		return false
	}
	defer f.w.close()
	if f.z.DeletionTimestamp == nil || f.m.DeletionTimestamp == nil || f.w.system != system || f.e.TaskID != task {
		return false
	}
	p, err := f.policy(ctx, t)
	return err == nil && p.Cancel && p.IsolationAccepted && p.Isolated && p.DeliveryStopped && p.CredentialsInvalid && p.StopStartVerified && p.MaintenanceApproved && time.Now().Before(p.ValidUntil) && f.live(ctx) && f.node(ctx) && ctx.Err() == nil
}
