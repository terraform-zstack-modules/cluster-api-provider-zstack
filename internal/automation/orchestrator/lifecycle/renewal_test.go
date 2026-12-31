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

package lifecycle

import (
	"testing"
	"time"

	g "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
)

func TestFenceRenewal(t *testing.T) {
	p := g.Permit{Authorization: g.Authorization{ApprovalID: "original", ValidUntil: time.Now().Add(time.Minute)}}
	rows := []g.Permit{p}
	before := digest(permitIdentity(rows))
	if rows[0] != p {
		t.Fatal("revision changed the live grant")
	}
	rows[0].ValidUntil = p.ValidUntil.Add(time.Minute)
	if digest(permitIdentity(rows)) != before {
		t.Fatal("ordinary issuer renewal invalidated the inventory")
	}
	rows[0].ApprovalID = "another"
	if digest(permitIdentity(rows)) == before || digest(permitIdentity(nil)) == before {
		t.Fatal("changed or withdrawn authority must invalidate inventory")
	}
	rows[0] = p
	rows[0].LogValidUntil = p.ValidUntil
	if digest(permitIdentity(rows)) == before {
		t.Fatal("independent evidence expiry must remain pinned")
	}
}
