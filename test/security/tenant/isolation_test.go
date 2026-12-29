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

package tenant

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	auth "k8s.io/api/authentication/v1"
	core "k8s.io/api/core/v1"
	rbac "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/webhook"
	"sigs.k8s.io/yaml"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	guard "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
)

const (
	configDir = "../../../config"
	clusters  = "zstackclusters"
	machines  = "zstackmachines"
	secrets   = "secrets"
	demo      = "demo"
	cross     = "cross-request"
	forbidden = http.StatusForbidden
)

type actor struct {
	client.Client
	user     string
	capture  *trace
	expected evidence
}
type project struct {
	namespace, credential string
	platform              infra.Platform
	user                  actor
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		clean(t, "setup error", []byte(err.Error()))
		t.Fatal(err)
	}
}

func load(t *testing.T, name string, obj client.Object) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(configDir, "rbac", name+".yaml"))
	must(t, err)
	must(t, yaml.UnmarshalStrict(data, obj))
}

func eventually(t *testing.T, check func() bool) {
	t.Helper()
	deadline := time.Now().Add(12 * time.Second)
	for !check() {
		if time.Now().After(deadline) {
			t.Fatal("authorization or admission cache did not converge")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func setup(t *testing.T) (client.Client, actor, []project) {
	t.Helper()
	ctx := t.Context()
	dir := t.TempDir()
	audit := filepath.Join(dir, "audit.jsonl")
	logPath := filepath.Join(dir, "api.log")
	log, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY, 0600)
	must(t, err)
	t.Cleanup(func() { must(t, log.Close()); scanOutput(t, logPath) })
	policy, err := filepath.Abs("audit.yaml")
	must(t, err)
	s := runtime.NewScheme()
	must(t, scheme.AddToScheme(s))
	must(t, infra.AddToScheme(s))
	env := &envtest.Environment{UseExistingCluster: new(false), Scheme: s, ErrorIfCRDPathMissing: true,
		CRDDirectoryPaths:     []string{configDir + "/crd/bases"},
		WebhookInstallOptions: envtest.WebhookInstallOptions{Paths: []string{configDir + "/webhook/manifests.yaml"}}}
	api := env.ControlPlane.GetAPIServer()
	api.Out, api.Err = log, log
	api.Configure().Set("authorization-mode", "RBAC").Set("audit-log-mode", "blocking").
		Set("audit-log-path", audit).Set("audit-policy-file", policy)
	expected := evidence{}
	cfg, err := env.Start()
	must(t, err)
	t.Cleanup(func() { expected.verify(t, audit) })
	t.Cleanup(func() { must(t, env.Stop()) })
	opts := env.WebhookInstallOptions
	server := webhook.NewServer(webhook.Options{Host: opts.LocalServingHost, Port: opts.LocalServingPort,
		CertDir: opts.LocalServingCertDir})
	sa := &core.ServiceAccount{}
	load(t, "service_account", sa)
	must(t, guard.Register(server, sa.Namespace, sa.Name))
	run, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- server.Start(run) }()
	t.Cleanup(func() { cancel(); must(t, <-done) })
	eventually(t, func() bool { return server.StartedChecker()(nil) == nil })
	options := client.Options{Scheme: s}
	admin, err := client.New(cfg, options)
	must(t, err)
	as := func(user string, config *rest.Config) actor {
		tr := &trace{}
		tr.attach(config)
		apiClient, err := client.New(config, options)
		must(t, err)
		return actor{apiClient, user, tr, expected}
	}
	must(t, admin.Create(ctx, &core.Namespace{ObjectMeta: metav1.ObjectMeta{Name: sa.Namespace}}))
	must(t, admin.Create(ctx, sa))
	for file, obj := range map[string]client.Object{
		"role": &rbac.ClusterRole{}, "role_binding": &rbac.ClusterRoleBinding{},
		"zstackcluster_viewer_role": &rbac.ClusterRole{}, "zstackmachine_viewer_role": &rbac.ClusterRole{},
	} {
		load(t, file, obj)
		must(t, admin.Create(ctx, obj))
	}
	token := &auth.TokenRequest{}
	must(t, admin.SubResource("token").Create(ctx, sa, token))
	managerCFG := rest.AnonymousClientConfig(cfg)
	managerCFG.BearerToken = token.Status.Token
	manager := as("system:serviceaccount:"+sa.Namespace+":"+sa.Name, managerCFG)
	projects := []project{
		{namespace: "team-a", credential: "cloud-a", platform: infra.PlatformCloud},
		{namespace: "team-b", credential: "zsvirt-b", platform: infra.PlatformZSVirt},
	}
	for i := range projects {
		p := &projects[i]
		user := "reader-" + p.namespace
		identity, err := env.AddUser(envtest.User{Name: user}, nil)
		must(t, err)
		p.user = as(user, identity.Config())
		seed(t, admin, *p)
	}
	return admin, manager, projects
}

func meta(ns, name string) metav1.ObjectMeta { return metav1.ObjectMeta{Namespace: ns, Name: name} }
func cluster(p project) *infra.ZStackCluster {
	return &infra.ZStackCluster{ObjectMeta: meta(p.namespace, demo), Spec: infra.ZStackClusterSpec{
		Platform: p.platform, Project: p.namespace, ConnectionSecret: p.credential,
		NetworkID: "network-" + p.namespace, EndpointPolicy: infra.EndpointManaged}}
}
func subject(p project) []rbac.Subject {
	return []rbac.Subject{{Kind: "User", Name: p.user.user, APIGroup: rbac.GroupName}}
}

func seed(t *testing.T, admin client.Client, p project) {
	t.Helper()
	ctx := t.Context()
	ns := p.namespace
	must(t, admin.Create(ctx, &core.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}))
	for _, role := range []string{"zstackcluster-viewer-role", "zstackmachine-viewer-role"} {
		must(t, admin.Create(ctx, &rbac.RoleBinding{ObjectMeta: meta(ns, role), Subjects: subject(p),
			RoleRef: rbac.RoleRef{Kind: "ClusterRole", Name: role, APIGroup: rbac.GroupName}}))
	}
	for _, name := range references(p) {
		must(t, admin.Create(ctx, &core.Secret{ObjectMeta: meta(ns, name),
			Data: map[string][]byte{"value": []byte(sensitive)}}))
	}
	must(t, admin.Create(ctx, cluster(p)))
	must(t, admin.Create(ctx, &infra.ZStackMachine{ObjectMeta: meta(ns, demo),
		Spec: infra.ZStackMachineSpec{MachineParameters: infra.MachineParameters{
			ImageID: "image", NetworkID: "network-" + ns, RootDiskGiB: 40, OfferingID: "worker"}}}))
}

func references(p project) []string {
	return []string{p.credential, "connection-ca", "node-bootstrap", "demo-kubeconfig"}
}

func annotation(key, value string) client.Patch {
	raw, _ := json.Marshal(map[string]any{"metadata": map[string]any{"annotations": map[string]string{key: value}}})
	return client.RawPatch(types.MergePatchType, raw)
}

func access(t *testing.T, m actor, p project) {
	t.Helper()
	ctx := t.Context()
	ns := p.namespace
	key := client.ObjectKey{Namespace: ns, Name: demo}
	eventually(t, func() bool {
		return p.user.Get(ctx, key, &infra.ZStackCluster{}) == nil && m.Get(ctx, key, &infra.ZStackMachine{}) == nil
	})
	p.user.check(t, "get", clusters, ns, demo, 200, p.user.Get(ctx, key, &infra.ZStackCluster{}))
	p.user.check(t, "get", machines, ns, demo, 200, p.user.Get(ctx, key, &infra.ZStackMachine{}))
	for _, name := range references(p) {
		ref := client.ObjectKey{Namespace: ns, Name: name}
		secret := &core.Secret{}
		m.check(t, "get", secrets, ns, name, 200, m.Get(ctx, ref, secret))
		if string(secret.Data["value"]) != sensitive {
			t.Fatal("reference read returned wrong content")
		}
		p.user.check(t, "get", secrets, ns, name, forbidden, p.user.Get(ctx, ref, &core.Secret{}))
	}
	for _, a := range []actor{m, p.user} {
		a.check(t, "list", secrets, ns, "", forbidden, a.List(ctx, &core.SecretList{}, client.InNamespace(ns)))
		a.check(t, "patch", secrets, ns, p.credential, forbidden,
			a.Patch(ctx, &core.Secret{ObjectMeta: meta(ns, p.credential)}, annotation("sample", sensitive)))
	}
	m.check(t, "patch", clusters, ns, demo, 200,
		m.Patch(ctx, cluster(p), annotation(infra.ClusterBindingAnnotation, "bound-"+ns)))
	m.check(t, "patch", machines, ns, demo, 200,
		m.Patch(ctx, &infra.ZStackMachine{ObjectMeta: meta(ns, demo)},
			annotation(infra.InstanceBindingAnnotation, "owned-"+ns)))
}

func denied(t *testing.T, p, target project) {
	t.Helper()
	a := p.user
	ns := target.namespace
	ctx := t.Context()
	key := client.ObjectKey{Namespace: ns, Name: demo}
	if ns != p.namespace {
		a.check(t, "get", clusters, ns, demo, forbidden, a.Get(ctx, key, &infra.ZStackCluster{}))
		a.check(t, "get", machines, ns, demo, forbidden, a.Get(ctx, key, &infra.ZStackMachine{}))
		for _, name := range references(target) {
			a.check(t, "get", secrets, ns, name, forbidden,
				a.Get(ctx, client.ObjectKey{Namespace: ns, Name: name}, &core.Secret{}))
		}
		forged := cluster(target)
		forged.Namespace = p.namespace
		forged.Name = cross
		a.check(t, "create", clusters, p.namespace, "", forbidden, a.Create(ctx, forged))
	}
	incoming := cluster(p)
	incoming.Namespace = ns
	incoming.Name = cross
	a.check(t, "create", clusters, ns, "", forbidden, a.Create(ctx, incoming))
	a.check(t, "patch", clusters, ns, demo, forbidden,
		a.Patch(ctx, cluster(target), annotation(infra.ClusterBindingAnnotation, sensitive)))
	a.check(t, "patch", machines, ns, demo, forbidden,
		a.Patch(ctx, &infra.ZStackMachine{ObjectMeta: meta(ns, demo)},
			annotation(infra.InstanceBindingAnnotation, sensitive)))
}

// Deliberately grant a local patch on two named fixtures only. Check that
// an otherwise authorized patch is still subject to the provider webhook.
func checkAdmission(t *testing.T, admin client.Client, p, other project) {
	t.Helper()
	ctx := t.Context()
	ns := p.namespace
	role := &rbac.Role{ObjectMeta: meta(ns, "patch-fixture"), Rules: []rbac.PolicyRule{{
		APIGroups: []string{infra.GroupVersion.Group}, Resources: []string{clusters, machines},
		ResourceNames: []string{demo}, Verbs: []string{"patch"},
	}}}
	must(t, admin.Create(ctx, role))
	must(t, admin.Create(ctx, &rbac.RoleBinding{ObjectMeta: meta(ns, role.Name), Subjects: subject(p),
		RoleRef: rbac.RoleRef{Kind: "Role", Name: role.Name, APIGroup: rbac.GroupName}}))
	eventually(t, func() bool { return p.user.Patch(ctx, cluster(p), annotation("safe", "ok"), client.DryRunAll) == nil })
	raw, _ := json.Marshal(map[string]any{"spec": map[string]string{"connectionSecret": other.credential}})
	err := p.user.Patch(ctx, cluster(p), client.RawPatch(types.MergePatchType, raw))
	p.user.check(t, "patch", clusters, ns, demo, forbidden, err)
	if !apierrors.IsForbidden(err) {
		t.Fatal("missing admission denial")
	}
	denied(t, p, p)
}

func snapshot(t *testing.T, admin client.Client, p project) []string {
	t.Helper()
	revisions := make([]string, 0, 2+len(references(p)))
	for _, obj := range []client.Object{&infra.ZStackCluster{}, &infra.ZStackMachine{}} {
		must(t, admin.Get(t.Context(), client.ObjectKey{Namespace: p.namespace, Name: demo}, obj))
		b, err := json.Marshal(obj)
		must(t, err)
		clean(t, "infrastructure state", b)
		revisions = append(revisions, obj.GetResourceVersion())
	}
	for _, name := range references(p) {
		secret := &core.Secret{}
		must(t, admin.Get(t.Context(), client.ObjectKey{Namespace: p.namespace, Name: name}, secret))
		revisions = append(revisions, secret.ResourceVersion)
	}
	return revisions
}

func TestTenantIsolation(t *testing.T) {
	admin, manager, projects := setup(t)
	before := map[string][]string{}
	for _, p := range projects {
		access(t, manager, p)
		before[p.namespace] = snapshot(t, admin, p)
	}
	for i, p := range projects {
		other := projects[1-i]
		denied(t, p, other)
		denied(t, p, p)
		checkAdmission(t, admin, p, other)
	}
	for _, p := range projects {
		key := client.ObjectKey{Namespace: p.namespace, Name: cross}
		if !apierrors.IsNotFound(admin.Get(t.Context(), key, &infra.ZStackCluster{})) {
			t.Fatal("cross-project submission persisted")
		}
		if !slices.Equal(before[p.namespace], snapshot(t, admin, p)) {
			t.Fatal("a protected object changed")
		}
	}

}
