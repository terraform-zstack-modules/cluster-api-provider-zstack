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

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	mt "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/maintenance"
)

// PowerPending is only a scheduling hint. Resume reads the journal again
// under the site gate before checking the exact machine and its permit.
func (r Controller) PowerPending(ctx context.Context, ref approval.Target) (power, checking bool, err error) {
	rows, err := r.ledger(ctx)
	if err != nil || ref.UID == "" {
		return false, false, errDenied
	}
	for _, j := range rows {
		if j.RequestUID == string(ref.UID) && (j.Phase == mt.Stopping || j.Phase == mt.Starting) {
			return true, false, nil
		}
		if j.RequestUID == string(ref.UID) && j.Phase == mt.Checking {
			checking = true
		}
	}
	return false, checking, nil
}
