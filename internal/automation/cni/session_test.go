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

package cni

import (
	"encoding/json"
	"testing"

	bundle "github.com/terraform-zstack-modules/cluster-api-provider-zstack/templates/addons/cni"
)

func TestTemporaryGrantBoundaries(t *testing.T) {
	grants, err := bundle.InstallerPermissions()
	if err != nil || len(grants) != 5 {
		t.Fatalf("permissions unavailable: %v", err)
	}
	kinds := []string{"ServiceAccount", "Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"}
	for i, want := range grants {
		if want.GetKind() != kinds[i] || want.GetName() != bundle.Account {
			t.Fatal("unsafe role/binding order")
		}
		live := want.DeepCopy()
		live.SetUID("confirmed")
		if !matches(want, *live) {
			t.Fatal("expected identical grant")
		}
		switch want.GetKind() {
		case "ServiceAccount":
			live.Object["secrets"] = []any{map[string]any{"name": "injected"}}
		case "ClusterRole":
			live.Object["aggregationRule"] = map[string]any{"clusterRoleSelectors": []any{}}
		case "Role":
			live.Object["rules"].([]any)[0].(map[string]any)["resourceNames"] = []any{"unexpected"}
		default:
			live.Object["subjects"].([]any)[0].(map[string]any)["name"] = "other"
		}
		if matches(want, *live) {
			t.Fatalf("accepted drift for %s", want.GetKind())
		}
	}
	data, err := json.Marshal(Authority{Key: []byte("sensitive")})
	if err != nil || string(data) != "{}" {
		t.Fatal("authority must not serialize")
	}
}
