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

package readiness

import (
	"testing"

	core "k8s.io/api/core/v1"
	rbac "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestRejectExtraAccess(t *testing.T) {
	ctx := t.Context()
	sa := objects("owner", viewer)[2].(*core.ServiceAccount)
	for _, who := range []string{runner, viewer} {
		for _, obj := range objects("owner", who) {
			copyObj := obj.DeepCopyObject().(client.Object)
			copyObj.SetUID("original")

			if n, ok := copyObj.(*core.Namespace); ok {
				n.Status.Phase = core.NamespaceActive
			}
			if !exact(obj, copyObj) {
				t.Fatal("rejected safe object")
			}
			copyObj.SetAnnotations(nil)
			if exact(obj, copyObj) {
				t.Fatal("adopted existing object")
			}
		}
	}
	role := &rbac.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "system:basic-user"}, Rules: []rbac.PolicyRule{{APIGroups: []string{"authentication.k8s.io"}, Resources: []string{"selfsubjectreviews"}, Verbs: []string{"create"}}}}
	b := &rbac.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "system:basic-user"}, RoleRef: rbac.RoleRef{Kind: "ClusterRole", Name: role.Name}, Subjects: []rbac.Subject{{Kind: "Group", Name: "system:authenticated"}}}
	api := fake.NewClientBuilder().WithObjects(role, b).Build()
	if !isolated(ctx, api, sa) {
		t.Fatal("rejected standard grants")
	}
	role.Rules = append(role.Rules, rbac.PolicyRule{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}})
	if api.Update(ctx, role) != nil || isolated(ctx, api, sa) {
		t.Fatal("accepted drifted built-in role")
	}
}
