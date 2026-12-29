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
	"time"

	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	strict "sigs.k8s.io/json"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/enrollment"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/registration"
)

type Enrollment = enrollment.Enrollment

type Authority struct {
	EnrollmentUID types.UID
	API           client.Reader
	Policy        client.ObjectKey
	PolicyUID     types.UID
	Journal       gateway.Store
	Site          gateway.Site
}

func (a Authority) policy(ctx context.Context) (*core.ConfigMap, error) {
	var cm core.ConfigMap
	if a.API == nil || a.Policy.Namespace == "" || a.Policy.Namespace == a.Site.Scope.Namespace || a.PolicyUID == "" ||
		a.API.Get(ctx, a.Policy, &cm) != nil || cm.UID != a.PolicyUID || cm.DeletionTimestamp != nil || cm.ResourceVersion == "" {
		return nil, errChanged
	}
	return &cm, nil
}

func (a Authority) Resolve(ctx context.Context, p *approval.Plan, l lease.Lease) (registration.Permit, error) {
	a.Policy.Name = "capz-site-enrollment"
	a.PolicyUID = a.EnrollmentUID
	cm, err := a.policy(ctx)
	if err != nil || p == nil || l.RequestUID == "" || l.RequestUID != p.Target.UID || l.Namespace != p.Target.Key.Namespace || l.Name != p.Target.Key.Name {
		return registration.Permit{}, errChanged
	}
	var e Enrollment
	if bad, err := strict.UnmarshalStrict([]byte(cm.Data["enrollment.json"]), &e); err != nil || len(bad) != 0 {
		return registration.Permit{}, errChanged
	}
	return e.Authorize(a.Site, p, l)
}

// Fence never treats disappearance of a policy as proof of revocation.
// Require an independently refreshed permit set plus an empty site journal.
func (a Authority) Fence(ctx context.Context, h registration.History) error {
	cm, err := a.policy(ctx)
	if err != nil || h.Target.UID == "" || h.Target.Key.Namespace != a.Site.Scope.Namespace || h.Binding.ConnectionID != a.Site.Scope.ConnectionID || h.ApprovalID == "" {
		return errChanged
	}
	var permits []gateway.Permit
	if bad, err := strict.UnmarshalStrict([]byte(cm.Data["permits.json"]), &permits); err != nil || len(bad) != 0 || permits == nil {
		return errChanged
	}
	for _, r := range permits {
		if r.Site != a.Site || blocksWithdrawal(r, h, time.Now()) {
			return errChanged
		}
	}
	pending, err := a.Journal.Pending(ctx, a.Site)
	if err != nil || len(pending) != 0 {
		return errChanged
	}
	live, err := a.policy(ctx)
	if err != nil || live.ResourceVersion != cm.ResourceVersion {
		return errChanged
	}
	return nil
}

// Maintenance writes use an approval distinct from the publication. They
// must expire or be withdrawn as well. Only separately authorized reads
// can survive for catalog lookup or reconciliation of historical evidence.
func blocksWithdrawal(r gateway.Permit, h registration.History, now time.Time) bool {
	return r.Target.RequestUID == string(h.Target.UID) && now.Before(r.ValidUntil) &&
		(r.ApprovalID == h.ApprovalID || r.Target.Action != gateway.ReadOriginal && r.Target.Action != gateway.ResolveCatalog)
}
