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

package site

import (
	u "github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/unattended"
)

const normalKind = "Normal"
const missingAudit = "MissingAudit"

// BootClosure is a reviewer attestation for an unissued reservation. It
// cannot authorize a new request or turn missing observations into a pass.
// Audit pins the original fault, authority withdrawal and both inventories.
type BootClosure struct {
	Plan, Audit, Retained                                                        string
	Unenrolled, NoRequest, NoPlatformWrites, CredentialsRemoved, InstanceRemoved bool
}

func (b Binding) validFor(p u.Plan, r u.Attempt, seen map[string]bool) bool {
	c := b.BeforeEnrollment
	if c == nil {
		return b.valid(p, r.ID, seen)
	}
	if r.Kind != normalKind || r.Outcome != "Blocked" || r.Failure != missingAudit ||
		r.RequestUID != "" || r.ClusterUID != "" || r.InfrastructureUID != "" ||
		r.Members == nil || len(r.Members) != 0 || r.Recovery.Recycled == nil || len(r.Recovery.Recycled) != 0 ||
		b.IdentityUID != "" || b.PolicyUID != "" || b.AttemptUID != r.ID || !attemptID.MatchString(r.ID) ||
		b.Connection.Platform != p.Platform || b.Connection.Project != p.Project || b.Connection.ID() != p.ConnectionID || p.ConnectionID == "" {
		return false
	}
	return c.matches(p, r) && b.Origin == u.Digest(b.raw()) && unique(seen, b.Origin)
}

func (c BootClosure) matches(p u.Plan, r u.Attempt) bool {
	return c.Unenrolled && c.NoRequest && c.NoPlatformWrites && c.CredentialsRemoved && c.InstanceRemoved &&
		c.Plan == (u.Ledger{Plan: p}).Checkpoint().Plan && c.Audit == r.Recovery.Audit && c.Retained == r.Recovery.RetainedBefore && c.Retained == r.Recovery.RetainedAfter &&
		digest.MatchString(c.Audit) && digest.MatchString(c.Retained) && c.Audit != c.Retained
}
