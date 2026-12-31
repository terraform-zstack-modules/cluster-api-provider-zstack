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

// Package vip checks whether an approved site may use its requested entry
// mode. This release has no qualified offline kube-vip profile.
package vip

import (
	"context"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	d "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
)

// CheckMode runs before reservation. The report is a decision about VIP
// only. Even a future positive report would still require a reviewed
// per-site profile, pinned offline artifacts and a verified renderer.
func CheckMode(platform c.Platform, mode string) error {
	report, verdict := lease.VIPReport(platform)
	if report == "" || verdict == "Unknown" || mode != lease.ExternalTCP {
		return lease.ErrMode
	}
	return nil
}

// CheckSubmission rechecks the refreshed ForSubmission plan before Submit.
// It never reserves a new address, changes modes or issues member grants.
// Submit owns the byte-locked template and the actual management API writes.
func CheckSubmission(ctx context.Context, m lease.Manager, p *approval.Plan) error {
	if p == nil {
		return lease.ErrMode
	}
	r, a := p.Request, p.Approvals
	platform := c.Platform(p.Grant.Identity.Platform)
	if CheckMode(platform, p.Grant.Policy.EndpointMode) != nil || r.Platform != string(platform) ||
		r.Endpoint.Mode != p.Grant.Policy.EndpointMode || a.Endpoint.Mode != r.Endpoint.Mode {
		return lease.ErrMode
	}
	l, err := m.Current(ctx, p)
	if err != nil {
		return err
	}
	if l.RequestUID != p.Target.UID || l.Namespace != r.Namespace || l.Name != r.Name || l.Project != r.Project || l.NetworkID != r.Network.ID ||
		l.ConnectionID != a.ConnectionID || l.ConnectionSecret != r.ConnectionSecret || l.Host != r.Endpoint.Host || l.Approval() != a.Endpoint {
		return lease.ErrOwner
	}
	_, err = d.Preflight(ctx, r, a)
	return err
}
