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
	"bytes"
	"io"
	"os"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	access "k8s.io/api/authorization/v1"
	rbac "k8s.io/api/rbac/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Exercise the shipped Roles against an isolated API server. No real
// tenant credentials or bootstrap objects are needed for authorization.
func verifyRoles(t *testing.T, api client.Client) {
	t.Helper()
	g := NewWithT(t)
	ctx := t.Context()
	for file, namespace := range map[string]string{"../rbac/request_submitter_role": meta.NamespaceDefault, "address": meta.NamespaceSystem, "address-tenant": meta.NamespaceDefault, "tenant": "default", "manager": "kube-system", "journal": "kube-public", "probe": "kube-node-lease"} {
		data, err := os.ReadFile("../../../config/automation/" + file + ".yaml")
		g.Expect(err).NotTo(HaveOccurred())
		d := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(data), 4096)
		for {
			var r rbac.Role
			err := d.Decode(&r)
			if err == io.EOF {
				break
			}
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(r.Kind).To(Equal("Role"))
			r.Namespace = namespace
			g.Expect(api.Create(ctx, &r)).To(Succeed())
			binding := &rbac.RoleBinding{ObjectMeta: meta.ObjectMeta{Name: r.Name, Namespace: namespace},
				Subjects: []rbac.Subject{{Kind: rbac.UserKind, Name: r.Name, APIGroup: rbac.GroupName}},
				RoleRef:  rbac.RoleRef{Kind: "Role", Name: r.Name, APIGroup: rbac.GroupName}}
			g.Expect(api.Create(ctx, binding)).To(Succeed())
		}
	}
	allowed := func(user, ns, verb, group, res, sub, name string) bool {
		review := &access.SubjectAccessReview{Spec: access.SubjectAccessReviewSpec{User: user, ResourceAttributes: &access.ResourceAttributes{Namespace: ns, Group: group, Resource: res, Subresource: sub, Name: name, Verb: verb}}}
		g.Expect(api.Create(ctx, review)).To(Succeed())
		return review.Status.Allowed
	}
	const (
		requester   = "zstack-request-submitter"
		submitter   = "capz-registered-submitter"
		apiGroup    = "infrastructure.cluster.x-k8s.io"
		manager     = "capz-request-ledgers"
		issuer      = "capz-issuer-policy"
		scale       = "capz-worker-scaler"
		group       = "cluster.x-k8s.io"
		deployments = "machinedeployments"
	)
	g.Eventually(func() bool {
		return allowed(requester, meta.NamespaceDefault, "create", apiGroup, "zstackclusterrequests", "", "") &&
			allowed(submitter, meta.NamespaceDefault, "create", group, "clusters", "", "") &&
			allowed("capz-address-observer", meta.NamespaceSystem, "patch", "", "configmaps", "", "capz-address-inventory") &&
			allowed(manager, meta.NamespaceSystem, "update", "", "secrets", "", "capz-registration") &&
			allowed(issuer, meta.NamespaceSystem, "patch", "", "configmaps", "", "capz-gateway-permits") &&
			allowed(scale, meta.NamespaceDefault, "update", group, deployments, "scale", "workers")
	}).WithTimeout(10 * time.Second).Should(BeTrue())
	g.Expect(allowed(requester, meta.NamespaceDefault, "create", group, "clusters", "", "")).To(BeFalse())
	g.Expect(allowed(requester, meta.NamespaceDefault, "get", "", "secrets", "", "bootstrap")).To(BeFalse())
	g.Expect(allowed(submitter, meta.NamespaceDefault, "update", group, deployments, "scale", "workers")).To(BeFalse())
	g.Expect(allowed(scale, meta.NamespaceDefault, "patch", group, "machines", "", "worker")).To(BeFalse())
	g.Expect(allowed("capz-address-observer", meta.NamespaceSystem, "patch", "", "configmaps", "", "capz-address-ownership")).To(BeFalse())
	g.Expect(allowed(manager, meta.NamespaceSystem, "update", "", "secrets", "", "platform")).To(BeFalse())
	g.Expect(allowed(manager, meta.NamespaceSystem, "patch", "", "configmaps", "", "capz-gateway-permits")).To(BeFalse())
	g.Expect(allowed(issuer, meta.NamespaceSystem, "update", "", "secrets", "", "capz-registration")).To(BeFalse())
	g.Expect(allowed(issuer, meta.NamespaceSystem, "get", "", "secrets", "", "platform")).To(BeFalse())
	g.Expect(allowed(issuer, meta.NamespaceSystem, "patch", "", "configmaps", "", "capz-site-enrollment")).To(BeFalse())
	g.Expect(allowed(scale, meta.NamespaceDefault, "update", group, deployments, "", "workers")).To(BeFalse())
	g.Expect(allowed(scale, meta.NamespaceSystem, "update", group, deployments, "scale", "workers")).To(BeFalse())
}
