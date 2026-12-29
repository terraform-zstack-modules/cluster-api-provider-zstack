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

// Package delivery creates a preflighted CAPI graph with create-only replay.
package delivery

import (
	"testing"

	auth "k8s.io/api/authentication/v1"
)

func TestDelegatedActor(t *testing.T) {
	p := plan{req: Request{Namespace: "tenant"}, approval: Approvals{Principal: "user", PrincipalUID: "user-id"}, managed: &Journal{Submitter: Submitter{"writer", "sa-id"}}}
	user := auth.UserInfo{Username: "user", UID: "user-id"}
	sa := auth.UserInfo{Username: "system:serviceaccount:tenant:writer", UID: "sa-id"}
	if !p.authorizedActor(sa) || p.authorizedActor(user) {
		t.Fatal("delegation not enforced")
	}
	changed := sa
	changed.UID = "other"
	if p.authorizedActor(changed) {
		t.Fatal("recreated account")
	}
	changed = sa
	changed.Username = "system:serviceaccount:other:writer"
	if p.authorizedActor(changed) {
		t.Fatal("other tenant")
	}
	p.managed.Submitter.UID = ""
	if p.authorizedActor(sa) || p.authorizedActor(user) {
		t.Fatal("partial delegation")
	}
	p.managed = nil
	if p.authorizedActor(sa) || !p.authorizedActor(user) {
		t.Fatal("legacy actor changed")
	}
}
