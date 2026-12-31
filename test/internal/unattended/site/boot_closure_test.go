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
	"testing"

	u "github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/unattended"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/release/v03/seal"
)

func TestUnissuedReservation(t *testing.T) {
	conn := seal.Connection{Platform: cloudPlatform, Endpoint: "https://site.example", Project: "trial", AccountUUID: "10000000000000000000000000000001"}
	p := u.Plan{ConnectionID: conn.ID(), Project: conn.Project, Platform: conn.Platform}
	c := BootClosure{Plan: (u.Ledger{Plan: p}).Checkpoint().Plan, Audit: u.Digest([]byte("withdrawal")), Retained: u.Digest([]byte("baseline")), Unenrolled: true, NoRequest: true, NoPlatformWrites: true, CredentialsRemoved: true, InstanceRemoved: true}
	r := u.Attempt{ID: sampleID, Kind: normalKind, Outcome: "Blocked", Failure: missingAudit, Members: []u.Member{}, Recovery: u.Closure{Audit: c.Audit, RetainedBefore: c.Retained, RetainedAfter: c.Retained, Recycled: []u.Recycled{}}}
	b := Binding{AttemptUID: r.ID, Connection: conn, BeforeEnrollment: &c}
	b.Origin = u.Digest(b.raw())
	seen := map[string]bool{}
	if b.valid(p, r.ID, seen) || !b.validFor(p, r, seen) || b.validFor(p, r, seen) {
		t.Fatal("reservation use")
	}
	for _, mutate := range []func(*u.Attempt){
		func(v *u.Attempt) { v.Outcome = passed },
		func(v *u.Attempt) { v.RequestUID = sampleID },
		func(v *u.Attempt) { v.Members = []u.Member{{}} },
		func(v *u.Attempt) { v.Recovery.Audit = v.Recovery.RetainedBefore },
		func(v *u.Attempt) { v.Recovery.RetainedAfter = "" },
	} {
		changed := r
		mutate(&changed)
		if b.validFor(p, changed, map[string]bool{}) {
			t.Fatal("accepted inconsistent closure")
		}
	}
	c.CredentialsRemoved = false
	b.Origin = u.Digest(b.raw())
	if b.validFor(p, r, map[string]bool{}) {
		t.Fatal("accepted live credentials")
	}
}
