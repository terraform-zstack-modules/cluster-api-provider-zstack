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
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	registrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/webhook"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
)

const (
	managerNS   = "cluster-api-provider-zstack-system"
	accountName = "cluster-api-provider-zstack-controller-manager"
	tenant      = "team-a"
	sentinel    = "synthetic-sensitive-marker"
)

func TestAdmission(t *testing.T) {
	g := NewWithT(t)
	ctx := t.Context()
	s := runtime.NewScheme()
	g.Expect(scheme.AddToScheme(s)).To(Succeed())
	g.Expect(infrav1.AddToScheme(s)).To(Succeed())
	env := &envtest.Environment{
		UseExistingCluster: new(false), Scheme: s,
		CRDDirectoryPaths: []string{"../../config/crd/bases"}, ErrorIfCRDPathMissing: true,
		WebhookInstallOptions: envtest.WebhookInstallOptions{Paths: []string{"../../config/webhook/manifests.yaml"}},
	}
	cfg, err := env.Start()
	g.Expect(err).NotTo(HaveOccurred())
	t.Cleanup(func() { g.Expect(env.Stop()).To(Succeed()) })
	options := env.WebhookInstallOptions
	g.Expect(options.ValidatingWebhooks).To(HaveLen(1))
	server := webhook.NewServer(webhook.Options{
		Host: options.LocalServingHost, Port: options.LocalServingPort, CertDir: options.LocalServingCertDir,
	})
	g.Expect(Register(server, "", accountName)).To(HaveOccurred())
	g.Expect(Register(server, managerNS, accountName)).To(Succeed())
	admin, err := client.New(cfg, client.Options{Scheme: s})
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(RegisterRequests(server, managerNS, accountName, admin)).To(Succeed())
	done := make(chan error, 1)
	run, cancel := context.WithCancel(ctx)
	go func() { done <- server.Start(run) }()
	t.Cleanup(func() { cancel(); g.Expect(<-done).To(Succeed()) })
	g.Eventually(func() error { return server.StartedChecker()(nil) }, 10*time.Second).Should(Succeed())

	as := func(user string) client.Client {
		config := rest.CopyConfig(cfg)
		if user != "" {
			config.Impersonate = rest.ImpersonationConfig{UserName: user}
		}
		c, clientErr := client.New(config, client.Options{Scheme: s})
		g.Expect(clientErr).NotTo(HaveOccurred())
		return c
	}
	writer := "system:serviceaccount:" + managerNS + ":" + accountName
	other := "system:serviceaccount:" + tenant + ":" + accountName
	const operator = "operator-a"
	g.Expect(admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: tenant}})).To(Succeed())
	// Deliberately give all three test identities the same namespace permissions,
	// including status, to prove admission adds protection beyond RBAC.
	role := &rbacv1.Role{ObjectMeta: meta("writers"), Rules: []rbacv1.PolicyRule{{
		APIGroups: []string{infrav1.GroupVersion.Group},
		Resources: []string{"zstackclusters", "zstackmachines", "zstackmachinetemplates", "zstackmachines/status"},
		Verbs:     []string{"get", "create", updateVerb, "patch", deleteVerb},
	}}}
	g.Expect(admin.Create(ctx, role)).To(Succeed())
	binding := &rbacv1.RoleBinding{ObjectMeta: meta(role.Name),
		RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: role.Name},
	}
	for _, user := range []string{operator, writer, other} {
		binding.Subjects = append(binding.Subjects, rbacv1.Subject{Kind: "User", APIGroup: rbacv1.GroupName, Name: user})
	}
	g.Expect(admin.Create(ctx, binding)).To(Succeed())
	user, controller, lookalike := as(operator), as(writer), as(other)
	// Wait until both authorization and admission caches have observed the fixtures.
	g.Eventually(func() error {
		return user.Create(ctx, machine(), client.DryRunAll)
	}, 10*time.Second).Should(Succeed())
	g.Eventually(func() bool {
		obj := machine()
		obj.Spec.ProviderID = sentinel
		return apierrors.IsForbidden(user.Create(ctx, obj, client.DryRunAll))
	}, 10*time.Second).Should(BeTrue())
	t.Run("cluster", func(t *testing.T) { checkCluster(t, user, controller) })
	t.Run("machine", func(t *testing.T) { checkMachine(t, user, controller, lookalike) })
	t.Run("template", func(t *testing.T) { checkTemplate(t, user) })
	t.Run("tenant requests", func(t *testing.T) { checkRequests(t, admin, as("alice"), as("bob"), controller) })
	t.Run("untrusted serving certificate fails closed", func(t *testing.T) {
		checkCertificate(t, admin, user, options.ValidatingWebhooks[0].Name)
	})
}

func meta(name string) metav1.ObjectMeta {
	return metav1.ObjectMeta{Name: name, Namespace: tenant}
}

func machine() *infrav1.ZStackMachine {
	return &infrav1.ZStackMachine{ObjectMeta: meta("demo-machine"), Spec: infrav1.ZStackMachineSpec{
		MachineParameters: infrav1.MachineParameters{ImageID: "image-demo-1", NetworkID: "network-a", RootDiskGiB: 40, OfferingID: "worker-demo"},
	}}
}

func checkCluster(t *testing.T, user, controller client.Client) {
	ctx, g := t.Context(), NewWithT(t)
	obj := &infrav1.ZStackCluster{ObjectMeta: meta("demo"), Spec: infrav1.ZStackClusterSpec{
		Platform: infrav1.PlatformCloud, Project: "project-a", ConnectionSecret: "cloud-a", NetworkID: "network-a", EndpointPolicy: infrav1.EndpointManaged,
	}}
	obj.Annotations = map[string]string{infrav1.ClusterBindingAnnotation: sentinel}
	forbidden(t, user.Create(ctx, obj))
	obj.Annotations = nil
	g.Expect(user.Create(ctx, obj)).To(Succeed())
	obj.Finalizers = []string{infrav1.ClusterFinalizer}
	forbidden(t, user.Update(ctx, obj))
	g.Expect(controller.Update(ctx, obj)).To(Succeed())
	stripped := obj.DeepCopy()
	stripped.Finalizers = nil
	forbidden(t, user.Update(ctx, stripped))
	obj.Finalizers = append(obj.Finalizers, "example.test/foreign")
	g.Expect(user.Update(ctx, obj)).To(Succeed())
	obj.Finalizers = []string{infrav1.ClusterFinalizer}
	g.Expect(user.Update(ctx, obj)).To(Succeed())
	obj.Finalizers = nil
	g.Expect(controller.Update(ctx, obj)).To(Succeed())
	obj.Annotations = map[string]string{infrav1.ClusterBindingAnnotation: "cluster-a"}
	forbidden(t, user.Update(ctx, obj))
	g.Expect(controller.Update(ctx, obj)).To(Succeed())
	altered := obj.DeepCopy()
	altered.Annotations[infrav1.ClusterBindingAnnotation] = sentinel
	forbidden(t, user.Update(ctx, altered))
	forbidden(t, controller.Update(ctx, altered))
	delete(altered.Annotations, infrav1.ClusterBindingAnnotation)
	forbidden(t, user.Update(ctx, altered))
	forbidden(t, controller.Update(ctx, altered))
	initial := obj.DeepCopy()
	g.Expect(user.Update(ctx, obj)).To(Succeed())
	g.Expect(obj.Spec).To(Equal(initial.Spec))
	g.Expect(obj.UID).To(Equal(initial.UID))
	g.Expect(obj.Generation).To(Equal(initial.Generation))
	obj.Spec.ControlPlaneEndpoint = &clusterv1.APIEndpoint{Host: "10.20.0.10", Port: 6443}
	forbidden(t, user.Update(ctx, obj))
	g.Expect(controller.Update(ctx, obj)).To(Succeed())
	changed := obj.DeepCopy()
	changed.Spec.Project = "project-b"
	g.Expect(apierrors.IsInvalid(user.Update(ctx, changed))).To(BeTrue())
	changed = obj.DeepCopy()
	changed.Spec.ConnectionSecret = "cloud-b"
	forbidden(t, user.Update(ctx, changed))
	changed = obj.DeepCopy()
	changed.Spec.ControlPlaneEndpoint = nil
	forbidden(t, user.Update(ctx, changed))
	g.Expect(user.Get(ctx, client.ObjectKeyFromObject(obj), changed)).To(Succeed())
	g.Expect(changed.Spec).To(Equal(obj.Spec))
}

func checkMachine(t *testing.T, user, controller, lookalike client.Client) {
	ctx, g := t.Context(), NewWithT(t)
	obj := machine()
	obj.Annotations = map[string]string{infrav1.InstanceBindingAnnotation: sentinel}
	forbidden(t, user.Create(ctx, obj))
	obj = machine()
	obj.Annotations = map[string]string{clusterv1.TemplateClonedFromNameAnnotation: "workers", clusterv1.TemplateClonedFromGroupKindAnnotation: "ZStackMachineTemplate.infrastructure.cluster.x-k8s.io"}
	g.Expect(user.Create(ctx, obj)).To(Succeed())
	obj.Annotations[infrav1.InstanceBindingAnnotation] = "binding-a"
	forbidden(t, user.Update(ctx, obj))
	forbidden(t, lookalike.Update(ctx, obj))
	g.Expect(controller.Update(ctx, obj)).To(Succeed())
	obj.Finalizers = []string{infrav1.MachineFinalizer}
	forbidden(t, user.Update(ctx, obj))
	obj.Annotations[infrav1.CreateJournalAnnotation] = "prepared"
	forbidden(t, lookalike.Update(ctx, obj))
	g.Expect(controller.Update(ctx, obj)).To(Succeed())
	stripped := obj.DeepCopy()
	stripped.Finalizers = nil
	forbidden(t, user.Update(ctx, stripped))
	forbidden(t, controller.Update(ctx, stripped))
	stripped = obj.DeepCopy()
	delete(stripped.Annotations, infrav1.CreateJournalAnnotation)
	forbidden(t, user.Update(ctx, stripped))
	forbidden(t, controller.Update(ctx, stripped))
	obj.Annotations[infrav1.CreateJournalAnnotation] = "claimed"
	forbidden(t, user.Update(ctx, obj))
	g.Expect(controller.Update(ctx, obj)).To(Succeed())
	obj.Spec.ProviderID = "zstack://cloud/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	forbidden(t, user.Update(ctx, obj))
	g.Expect(controller.Update(ctx, obj)).To(Succeed())
	obj.Annotations[infrav1.NodeUIDAnnotation] = "uid-a"
	forbidden(t, user.Update(ctx, obj))
	forbidden(t, lookalike.Update(ctx, obj))
	g.Expect(controller.Update(ctx, obj)).To(Succeed())
	replaced := obj.DeepCopy()
	replaced.Annotations[infrav1.NodeUIDAnnotation] = "uid-b"
	forbidden(t, controller.Update(ctx, replaced))
	delete(replaced.Annotations, infrav1.NodeUIDAnnotation)
	forbidden(t, user.Update(ctx, replaced))
	forbidden(t, controller.Update(ctx, replaced))
	obj.Status.VMUUID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	forbidden(t, user.Status().Update(ctx, obj))
	g.Expect(controller.Status().Update(ctx, obj)).To(Succeed())
	obj.Labels = map[string]string{"example.com/team": "demo"}
	g.Expect(user.Update(ctx, obj)).To(Succeed())
	changed := obj.DeepCopy()
	changed.Spec.ProviderID = ""
	forbidden(t, user.Update(ctx, changed))
	changed = obj.DeepCopy()
	changed.Annotations[infrav1.InstanceBindingAnnotation] = sentinel
	forbidden(t, user.Update(ctx, changed))
	forbidden(t, controller.Update(ctx, changed))
	patch := client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"annotations":{"`+infrav1.InstanceBindingAnnotation+`":null}}}`))
	forbidden(t, user.Patch(ctx, changed, patch))
	g.Expect(user.Get(ctx, client.ObjectKeyFromObject(obj), changed)).To(Succeed())
	g.Expect(changed.Annotations).To(Equal(obj.Annotations))
	g.Expect(changed.Spec).To(Equal(obj.Spec))
	g.Expect(changed.Status).To(Equal(obj.Status))
	checkRetireClaim(t, user, controller, changed)
}

func checkTemplate(t *testing.T, user client.Client) {
	ctx, g := t.Context(), NewWithT(t)
	obj := &infrav1.ZStackMachineTemplate{ObjectMeta: meta("workers")}
	obj.Spec.Template.Spec = machine().Spec.MachineParameters
	raw, err := json.Marshal(obj)
	g.Expect(err).NotTo(HaveOccurred())
	obj.Annotations = map[string]string{corev1.LastAppliedConfigAnnotation: string(raw)}
	obj.Spec.Template.Spec.CPU = 2
	g.Expect(apierrors.IsInvalid(user.Create(ctx, obj))).To(BeTrue())
	obj.Spec.Template.Spec.CPU = 0
	g.Expect(user.Create(ctx, obj)).To(Succeed())
	before := obj.DeepCopy()
	g.Expect(user.Update(ctx, obj)).To(Succeed())
	g.Expect(obj.Spec).To(Equal(before.Spec))
	g.Expect(obj.Generation).To(Equal(before.Generation))
	for _, key := range []string{"credentials", "userData", "providerID", "taskID", "vmUUID"} {
		changed := obj.DeepCopy()
		changed.Annotations[corev1.LastAppliedConfigAnnotation] = strings.Replace(string(raw), `"imageID":`, `"`+key+`":"`+sentinel+`","imageID":`, 1)
		forbidden(t, user.Update(ctx, changed))
	}
	for _, hidden := range []string{infrav1.ClusterBindingAnnotation, infrav1.InstanceBindingAnnotation, "example.com/credentials", corev1.LastAppliedConfigAnnotation} {
		changed := obj.DeepCopy()
		input := before.DeepCopy()
		input.ObjectMeta = meta("workers")
		input.Annotations = map[string]string{hidden: sentinel}
		encoded, marshalErr := json.Marshal(input)
		g.Expect(marshalErr).NotTo(HaveOccurred())
		changed.Annotations[corev1.LastAppliedConfigAnnotation] = string(encoded)
		forbidden(t, user.Update(ctx, changed))
	}
	for _, key := range []string{"example.com/user-data", "example.com/credentials", infrav1.InstanceBindingAnnotation} {
		changed := obj.DeepCopy()
		changed.Annotations[key] = sentinel
		forbidden(t, user.Update(ctx, changed))
	}
	var got infrav1.ZStackMachineTemplate
	g.Expect(user.Get(ctx, client.ObjectKeyFromObject(obj), &got)).To(Succeed())
	g.Expect(got.Annotations).To(Equal(before.Annotations))
	g.Expect(got.Spec).To(Equal(before.Spec))
}

func forbidden(t *testing.T, err error) {
	t.Helper()
	if !apierrors.IsForbidden(err) || !strings.Contains(err.Error(), "denied the request") || strings.Contains(err.Error(), sentinel) {
		t.Fatal("expected a sanitized admission denial")
	}
}

func checkCertificate(t *testing.T, admin, user client.Client, name string) {
	ctx, g := t.Context(), NewWithT(t)
	config := &registrationv1.ValidatingWebhookConfiguration{}
	g.Expect(admin.Get(ctx, client.ObjectKey{Name: name}, config)).To(Succeed())
	// Removing the ephemeral signer from trust must make the API server reject a
	// previously valid write. Use dry-run while waiting for the informer update.
	config.Webhooks[0].ClientConfig.CABundle = nil
	g.Expect(admin.Update(ctx, config)).To(Succeed())
	obj := machine()
	obj.Name = "bad-ca"
	g.Eventually(func() bool {
		err := user.Create(ctx, obj.DeepCopy(), client.DryRunAll)
		return apierrors.IsInternalError(err) && strings.Contains(err.Error(), "x509")
	}, 15*time.Second).Should(BeTrue())
	g.Expect(apierrors.IsInternalError(user.Create(ctx, obj))).To(BeTrue())
	g.Expect(apierrors.IsNotFound(admin.Get(ctx, client.ObjectKeyFromObject(obj), machine()))).To(BeTrue())
}

func checkRetireClaim(t *testing.T, user, controller client.Client, obj *infrav1.ZStackMachine) {
	ctx, g := t.Context(), NewWithT(t)
	obj.Annotations[infrav1.RetireClaimAnnotation] = "retire"
	forbidden(t, controller.Update(ctx, obj))
	g.Expect(user.Delete(ctx, obj)).To(Succeed())
	g.Expect(user.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
	obj.Annotations[infrav1.RetireClaimAnnotation] = "retire"
	forbidden(t, user.Update(ctx, obj))
	g.Expect(controller.Update(ctx, obj)).To(Succeed())
	changed := obj.DeepCopy()
	changed.Annotations[infrav1.RetireClaimAnnotation] = "other"
	forbidden(t, controller.Update(ctx, changed))
	delete(changed.Annotations, infrav1.RetireClaimAnnotation)
	forbidden(t, user.Update(ctx, changed))
	forbidden(t, controller.Update(ctx, changed))
	changed = obj.DeepCopy()
	changed.Annotations[infrav1.CreateJournalAnnotation] = "prepared"
	forbidden(t, controller.Update(ctx, changed))
	obj.Finalizers = nil
	forbidden(t, user.Update(ctx, obj))
	g.Expect(controller.Update(ctx, obj)).To(Succeed())
}
