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

package registration

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func TestProjectionKeepsHistoricalScope(t *testing.T) {
	raw, err := os.ReadFile("testdata/registration-v2.json")
	var doc document
	if err != nil || json.Unmarshal(raw, &doc) != nil || len(doc.Grants) != 2 {
		t.Fatal("fixture")
	}
	g := doc.Grants[1]
	g.ValidUntil = time.Now().Add(time.Hour).UTC()
	g.Evidence.LogIsolation.ScannedAt = time.Now().Add(-time.Minute).UTC()
	g.Evidence.LogIsolation.ValidUntil = g.ValidUntil
	base := []byte(`{"version":2,"grants":[]}`)
	if _, _, err = MergeProjection(base, g.ClusterUID, "", (*Projection)(&g)); err == nil {
		t.Fatal("republished manual grant")
	}
	g.Evidence.RequestUID = "request"
	g.Evidence.LogScope = CAPZLogs
	merged, rev, err := MergeProjection(base, g.ClusterUID, "", (*Projection)(&g))
	if err != nil || rev == "" {
		t.Fatal("insert", err)
	}
	for _, token := range []string{"", "not-owned"} {
		if _, _, err = MergeProjection(merged, g.ClusterUID, token, (*Projection)(&g)); err == nil {
			t.Fatal("adopted foreign row")
		}
	}
	bad := g
	bad.Evidence.LogScope = "Other"
	if bad.valid(2) {
		t.Fatal("unknown log scope")
	}
	bad = g
	bad.Evidence.RequestUID = ""
	if bad.valid(2) {
		t.Fatal("unbound scope")
	}
	bad = g
	bad.Evidence.LogIsolation.NoSensitiveOutput = false
	if _, _, err = MergeProjection(merged, g.ClusterUID, rev, (*Projection)(&bad)); err == nil {
		t.Fatal("leak")
	}
	f := externalFixture(t, g.Platform)
	f.g = g
	f.machine.UID = "worker-id"
	f.owner.Name = g.ClusterName
	f.owner.UID = types.UID(g.ClusterUID)
	f.infra.UID = types.UID(g.InfrastructureUID)
	f.infra.Spec.Project = g.Project
	f.infra.Spec.ConnectionSecret = g.Credential
	f.infra.Spec.NetworkID = g.NetworkID
	f.owner.Spec.ControlPlaneEndpoint = g.endpoint()
	f.machine.Spec.ClusterName = g.ClusterName
	f.vm.Spec.ImageID = g.ImageID
	f.vm.Spec.NetworkID = g.NetworkID
	f.vm.Spec.RootDiskGiB = g.Worker.RootDiskGiB
	f.writeExternal(t)
	scoped, err := f.check(t.Context())
	b := c.Binding{Scope: g.scope(), ClusterUID: g.ClusterUID, MachineUID: string(f.machine.UID), VMUUID: strings.Repeat("e", 32)}
	if err != nil || f.AuthorizeCreate(scoped, b) != c.Denied {
		t.Fatal("missing live check", err)
	}
	f.CurrentPublication = func(_ context.Context, uid, revision string) bool {
		return uid == g.Evidence.RequestUID && revision == rev
	}
	if f.AuthorizeCreate(scoped, b) != c.Allowed {
		t.Fatal("live publication rejected")
	}
	req := identity.Request{Namespace: g.Namespace, Platform: g.Platform, NetworkID: g.NetworkID, Project: g.Project, ConnectionSecret: client.ObjectKey{Namespace: g.Namespace, Name: g.Credential}}
	if _, err = f.Authorize(scoped, req); err != nil {
		t.Fatal("metadata binding should remain available")
	}
	if _, err = f.directLogin(scoped, req); err == nil {
		t.Fatal("attempted tenant login for managed registration")
	}
	if _, _, err = MergeProjection(merged, g.ClusterUID, rev, nil); err != nil {
		t.Fatal("withdraw", err)
	}
}
