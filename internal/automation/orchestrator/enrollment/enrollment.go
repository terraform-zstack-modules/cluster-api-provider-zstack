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

package enrollment

import (
	"crypto/sha256"
	"fmt"
	"time"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/registration"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
)

// Enrollment belongs to the site authority. It cannot be edited by the
// manager or substituted by changing the tenant's request or status.
type Enrollment struct {
	Owner              webhook.RequestOwner
	Site               gateway.Site
	ImageID, NetworkID string
	Permit             registration.Permit
}

func (e Enrollment) Authorize(site gateway.Site, p *approval.Plan, l lease.Lease) (registration.Permit, error) {
	r := e.Permit
	if p == nil || e.Site != site || e.Site.Scope != l.Target().Key.Scope || e.Site.AccountUUID != l.AccountUUID ||
		e.ImageID == "" || e.NetworkID == "" || e.ImageID != p.Grant.Policy.ImageID || e.NetworkID != l.NetworkID || l.NetworkID != p.Grant.Policy.NetworkID ||
		e.Owner.Principal != p.Approvals.Principal || e.Owner.PrincipalUID != p.Approvals.PrincipalUID || e.Owner.PolicyUID != p.Grant.Binding.PolicyUID ||
		e.Owner.ConnectionID != p.Grant.Binding.ConnectionID || r.Binding != p.Grant.Binding || r.LogDigest != p.LogDigest ||
		!r.LogValidUntil.Equal(p.Report.ValidUntil) || !time.Now().Before(r.ValidUntil) || r.ApprovalID == "" || r.ReservationRevision != "" ||
		r.Capabilities != c.Allowed || !r.CAPZLogs || !r.ProtectedBindings || !r.DeliveryVerified || !r.MetadataIsolated || l.ReservationRevision == "" {
		return registration.Permit{}, gateway.ErrDenied
	}
	r.ApprovalID = e.ApprovalID(l)
	r.ReservationRevision = l.ReservationRevision
	return r, nil
}

func (e Enrollment) ApprovalID(l lease.Lease) string {
	digest := sha256.Sum256([]byte(fmt.Sprintf("%q", []string{e.Permit.ApprovalID, string(l.RequestUID), l.ReservationID, l.ReservationRevision})))
	return fmt.Sprintf("%x", digest[:16])
}
