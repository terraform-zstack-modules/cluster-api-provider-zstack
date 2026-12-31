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

package webhook

import (
	"os"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
)

const deleteVerb = "delete"
const updateVerb = "update"

func checkRequests(t *testing.T, admin, alice, bob, manager client.Client) {
	ctx, g := t.Context(), NewWithT(t)
	read := func(path string, obj any) {
		t.Helper()
		b, err := os.ReadFile("../../config/" + path + ".yaml")
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(yaml.UnmarshalStrict(b, obj)).To(Succeed())
	}
	create := func(obj client.Object) { t.Helper(); g.Expect(admin.Create(ctx, obj)).To(Succeed()) }
	system := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: managerNS}}
	create(system)
	a := &corev1.Namespace{}
	g.Expect(admin.Get(ctx, client.ObjectKey{Name: tenant}, a)).To(Succeed())
	b := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team-b"}}
	create(b)
	submitter := &rbacv1.Role{}
	read("rbac/request_submitter_role", submitter)
	g.Expect(submitter.Rules).To(Equal([]rbacv1.PolicyRule{{APIGroups: []string{infra.GroupVersion.Group}, Resources: []string{"zstackclusterrequests"}, Verbs: []string{"get", "create", updateVerb, "patch", deleteVerb}}}))
	bind := func(ns, user string, role *rbacv1.Role) {
		role.Namespace = ns
		create(role)
		create(&rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: role.Name},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: role.Name},
			Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: "User", Name: user}},
		})
	}
	bind(a.Name, "alice", submitter.DeepCopy())
	bind(b.Name, "bob", submitter.DeepCopy())
	// Exercise the actual generated manager rules, not an admin bypass.
	role := &rbacv1.ClusterRole{}
	read("rbac/role", role)
	create(role)
	create(&rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: role.Name},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: role.Name},
		Subjects:   []rbacv1.Subject{{Kind: "ServiceAccount", Name: accountName, Namespace: managerNS}},
	})
	ref := func(o client.Object) infra.SiteReference {
		return infra.SiteReference{Name: o.GetName(), UID: string(o.GetUID())}
	}
	sample := func(ns *corev1.Namespace, platform infra.Platform) (*infra.ZStackClusterRequest, *infra.ZStackResourcePolicy) {
		req := &infra.ZStackClusterRequest{}
		read("samples/request-"+string(platform), req)
		req.Namespace = ns.Name
		cred := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "login-" + string(platform), Namespace: managerNS}}
		ca := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "ca-" + string(platform), Namespace: managerNS}}
		create(cred)
		create(ca)
		id := &infra.ZStackClusterIdentity{ObjectMeta: metav1.ObjectMeta{Name: req.Spec.IdentityRef}, Spec: infra.ZStackClusterIdentitySpec{
			Platform: platform, Endpoint: "https://" + string(platform) + ".example.invalid", ServerVersion: "5.5.31", Credential: ref(cred), CA: ref(ca), CAResourceVersion: ca.ResourceVersion}}
		create(id)
		p := &infra.ZStackResourcePolicy{ObjectMeta: metav1.ObjectMeta{Name: req.Spec.PolicyRef}, Spec: infra.ZStackResourcePolicySpec{
			IdentityRef: ref(id), NamespaceSelector: ref(ns), Project: ns.Name, AccountUUID: strings.Repeat("1", 32), NetworkID: strings.Repeat("2", 32), ImageID: strings.Repeat("3", 32),
			KubernetesVersion: "v1.37.4", NodeQuota: 4, EndpointMode: "ExternalTCP", AddressPool: "192.0.2.16/28", Retirement: "Delay", Enabled: true, ValidUntil: metav1.NewTime(time.Now().Add(time.Hour))}}
		create(p)
		return req, p
	}
	first, policy := sample(a, infra.PlatformCloud)
	second, _ := sample(b, infra.PlatformZSVirt)
	g.Eventually(func() error {
		dry := first.DeepCopy()
		if err := alice.Create(ctx, dry, client.DryRunAll); err != nil {
			return err
		}
		_, err := ReadRequestOwner(dry)
		return err
	}, 12*time.Second).Should(Succeed())

	for _, field := range []string{"credential", "script", "endpoint", "approved", "principal", "IdentityRef"} {
		obj, err := runtime.DefaultUnstructuredConverter.ToUnstructured(first)
		g.Expect(err).NotTo(HaveOccurred())
		obj["spec"].(map[string]any)[field] = sentinel
		forbidden(t, alice.Create(ctx, &unstructured.Unstructured{Object: obj}, &client.CreateOptions{FieldValidation: metav1.FieldValidationIgnore}))
	}
	reject := func(mutate func(*infra.ZStackClusterRequest)) {
		t.Helper()
		bad := first.DeepCopy()
		mutate(bad)
		forbidden(t, alice.Create(ctx, bad))
	}
	reject(func(o *infra.ZStackClusterRequest) {
		o.Annotations = map[string]string{infra.RequestOwnerAnnotation: sentinel}
	})
	reject(func(o *infra.ZStackClusterRequest) {
		o.Annotations = map[string]string{corev1.LastAppliedConfigAnnotation: sentinel}
	})
	reject(func(o *infra.ZStackClusterRequest) { o.Finalizers = []string{infra.RequestFinalizer} })
	reject(func(o *infra.ZStackClusterRequest) { o.Spec = second.Spec })
	reject(func(o *infra.ZStackClusterRequest) { o.Spec.WorkerReplicas = 0 })
	reject(func(o *infra.ZStackClusterRequest) { o.Spec.WorkerReplicas = 4 })
	reject(func(o *infra.ZStackClusterRequest) { o.Spec.KubernetesVersion = "v1.36.1" })

	obj := first.DeepCopy()
	g.Expect(alice.Create(ctx, obj)).To(Succeed())
	owner, err := ReadRequestOwner(obj)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(owner.Principal).To(Equal("alice"))
	g.Expect(owner.PolicyUID).To(Equal(string(policy.UID)))
	g.Expect(owner.ConnectionID).To(Equal(policy.Spec.IdentityRef.UID))
	g.Expect(obj.UID).NotTo(BeEmpty())
	key := client.ObjectKeyFromObject(obj)
	g.Expect(bob.Create(ctx, second)).To(Succeed())
	g.Expect(apierrors.IsForbidden(bob.Get(ctx, key, &infra.ZStackClusterRequest{}))).To(BeTrue())
	g.Expect(apierrors.IsForbidden(alice.Get(ctx, client.ObjectKeyFromObject(second), &infra.ZStackClusterRequest{}))).To(BeTrue())
	g.Expect(apierrors.IsForbidden(alice.Status().Update(ctx, obj.DeepCopy()))).To(BeTrue())
	// Accidentally granting extra write permissions must not bypass admission.
	bind(a.Name, "bob", &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "extra"}, Rules: []rbacv1.PolicyRule{{
		APIGroups: []string{infra.GroupVersion.Group}, Resources: []string{"zstackclusterrequests", "zstackclusterrequests/status"}, Verbs: []string{updateVerb, deleteVerb},
	}}})
	g.Eventually(func() bool {
		err := bob.Update(ctx, obj.DeepCopy())
		return apierrors.IsForbidden(err) && strings.Contains(err.Error(), "denied the request")
	}, 10*time.Second).Should(BeTrue())
	forbidden(t, bob.Delete(ctx, obj.DeepCopy()))
	forbidden(t, bob.Status().Update(ctx, obj.DeepCopy()))

	patch := func(user client.Client, raw string) error {
		return user.Patch(ctx, obj.DeepCopy(), client.RawPatch(types.MergePatchType, []byte(raw)))
	}
	forbidden(t, patch(alice, `{"metadata":{"annotations":null}}`))
	forbidden(t, patch(manager, `{"spec":{"workerReplicas":3}}`))
	forbidden(t, patch(alice, `{"spec":{"approved":true}}`))
	forbidden(t, patch(alice, `{"spec":{"workerReplicas":4}}`))
	forbidden(t, patch(alice, `{"metadata":{"finalizers":["infrastructure.cluster.x-k8s.io/zstackclusterrequest"]}}`))
	g.Expect(patch(alice, `{"spec":{"identityRef":"site-zsvirt"}}`)).To(HaveOccurred())
	g.Expect(patch(manager, `{"metadata":{"finalizers":["infrastructure.cluster.x-k8s.io/zstackclusterrequest"]}}`)).To(Succeed())
	g.Expect(alice.Get(ctx, key, obj)).To(Succeed())
	forbidden(t, patch(alice, `{"metadata":{"finalizers":null}}`))
	forbidden(t, patch(manager, `{"metadata":{"finalizers":null}}`))
	obj.Spec.WorkerReplicas = 3
	g.Expect(alice.Update(ctx, obj)).To(Succeed())
	g.Expect(obj.Generation).To(Equal(int64(2)))
	status := client.RawPatch(types.MergePatchType, []byte(`{"status":{"observedGeneration":2,"phase":"Ready","reason":"Delivered","clusterUID":"cluster-a","infrastructureUID":"infra-a"}}`))
	g.Expect(manager.Status().Patch(ctx, obj, status)).To(Succeed())
	g.Expect(obj.Status.ClusterUID).To(Equal("cluster-a"))
	for _, raw := range []string{`{"status":{"observedGeneration":1}}`, `{"status":{"infrastructureUID":"other"}}`} {
		forbidden(t, manager.Status().Patch(ctx, obj.DeepCopy(), client.RawPatch(types.MergePatchType, []byte(raw))))
	}
	policy.Spec.Enabled = false
	g.Expect(admin.Update(ctx, policy)).To(Succeed())
	forbidden(t, patch(alice, `{"spec":{"workerReplicas":1}}`))
	g.Expect(alice.Delete(ctx, obj)).To(Succeed())
	g.Expect(alice.Get(ctx, key, obj)).To(Succeed())
	g.Expect(obj.DeletionTimestamp).NotTo(BeNil())
	g.Expect(patch(manager, `{"metadata":{"finalizers":null}}`)).To(Succeed())
	g.Expect(apierrors.IsNotFound(alice.Get(ctx, key, &infra.ZStackClusterRequest{}))).To(BeTrue())
	policy.Spec.Enabled = true
	g.Expect(admin.Update(ctx, policy)).To(Succeed())
	g.Expect(alice.Create(ctx, first)).To(Succeed())
	g.Expect(first.UID).NotTo(Equal(obj.UID))
	g.Expect(first.Status).To(BeZero())
	// A delayed cancellation must not delete the replacement with the same name.
	g.Expect(apierrors.IsConflict(alice.Delete(ctx, first, client.Preconditions{UID: &obj.UID}))).To(BeTrue())
	g.Expect(alice.Delete(ctx, first)).To(Succeed())
	g.Expect(bob.Delete(ctx, second)).To(Succeed())
}
