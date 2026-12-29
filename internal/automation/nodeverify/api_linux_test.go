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

package nodeverify

import (
	"context"
	"errors"
	"time"

	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	auth "k8s.io/api/authentication/v1"
	coord "k8s.io/api/coordination/v1"
	core "k8s.io/api/core/v1"
	rbac "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/wait"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	a "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
)

const (
	getVerb      = "get"
	nodeLoopback = "127.0.0.1"
)

func workloadAPI(t *testing.T) (*envtest.Environment, client.Client, *runtime.Scheme) {
	t.Helper()
	path, err := exec.CommandContext(t.Context(), "go", "list", "-m", "-f", "{{.Dir}}", "sigs.k8s.io/cluster-api").Output()
	must(t, err)
	paths := make([]string, 1, 3)
	paths[0] = "../../../config/crd/bases"
	for _, kind := range []string{"clusters", "machines"} {
		paths = append(paths, filepath.Join(strings.TrimSpace(string(path)), "core/config/crd/bases", "cluster.x-k8s.io_"+kind+".yaml"))
	}
	env := envtest.Environment{UseExistingCluster: new(false), CRDDirectoryPaths: paths, ErrorIfCRDPathMissing: true}
	cfg, err := env.Start()
	must(t, err)
	t.Cleanup(func() { must(t, env.Stop()) })
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{auth.AddToScheme, core.AddToScheme, coord.AddToScheme, rbac.AddToScheme, clusterv1.AddToScheme, infra.AddToScheme} {
		must(t, add(scheme))
	}
	api, err := client.New(cfg, client.Options{Scheme: scheme})
	must(t, err)
	return &env, api, scheme
}

func TestRegisteredAPI(t *testing.T) {
	env, api, scheme := workloadAPI(t)
	f := setup(t, c.Cloud, "absent", api)
	f.session.Workload = restricted(t, env, api, scheme, "node-"+f.grant.Operation.Binding.VMUUID)
	cl, err := New(f.site)
	must(t, err)
	cl.platform = func(*identity.Pool) platformReader { return f }
	out, err := cl.Collect(t.Context(), f.grant.Target)
	must(t, err)
	if out.Mode != Pinned || out.Subject.NodeUID == "" {
		t.Fatal("missing registered node")
	}
	var n core.Node
	must(t, api.Get(t.Context(), client.ObjectKey{Name: "node-" + f.grant.Operation.Binding.VMUUID}, &n))
	n.Status.NodeInfo.BootID = otherBoot
	must(t, api.Status().Update(t.Context(), &n))
	out, err = cl.Collect(t.Context(), f.grant.Target)
	if !errors.Is(err, a.ErrBinding) || out != (Observation{}) || f.requests.Load() != 1 {
		t.Fatal("stale binding")
	}
}

func restricted(t *testing.T, env *envtest.Environment, api client.Client, scheme *runtime.Scheme, name string) client.Client {
	t.Helper()
	ctx := t.Context()
	const reader = "observation-reader"
	user, err := env.AddUser(envtest.User{Name: reader}, nil)
	must(t, err)
	r, err := client.New(user.Config(), client.Options{Scheme: scheme})
	must(t, err)
	must(t, api.Create(ctx, &rbac.ClusterRole{ObjectMeta: meta.ObjectMeta{Name: reader}, Rules: []rbac.PolicyRule{
		{APIGroups: []string{auth.GroupName}, Resources: []string{"tokenreviews"}, Verbs: []string{"create"}},
		{APIGroups: []string{""}, Resources: []string{"nodes"}, Verbs: []string{"list"}},
		{APIGroups: []string{""}, Resources: []string{"namespaces"}, ResourceNames: []string{"kube-system"}, Verbs: []string{getVerb}},
	}}))
	subject := []rbac.Subject{{Kind: "User", APIGroup: rbac.GroupName, Name: reader}}
	must(t, api.Create(ctx, &rbac.ClusterRoleBinding{ObjectMeta: meta.ObjectMeta{Name: reader}, RoleRef: rbac.RoleRef{APIGroup: rbac.GroupName, Kind: "ClusterRole", Name: reader}, Subjects: subject}))
	obj := meta.ObjectMeta{Name: reader, Namespace: "kube-node-lease"}
	must(t, api.Create(ctx, &rbac.Role{ObjectMeta: obj, Rules: []rbac.PolicyRule{{APIGroups: []string{coord.GroupName}, Resources: []string{"leases"}, ResourceNames: []string{name}, Verbs: []string{getVerb}}}}))
	must(t, api.Create(ctx, &rbac.RoleBinding{ObjectMeta: obj, RoleRef: rbac.RoleRef{APIGroup: rbac.GroupName, Kind: "Role", Name: reader}, Subjects: subject}))
	must(t, wait.PollUntilContextTimeout(ctx, 50*time.Millisecond, 5*time.Second, true, func(ctx context.Context) (bool, error) {
		return r.List(ctx, &core.NodeList{}) == nil && r.Get(ctx, client.ObjectKey{Namespace: obj.Namespace, Name: name}, &coord.Lease{}) == nil, nil
	}))
	if !apierrors.IsForbidden(r.List(ctx, &core.SecretList{})) || !apierrors.IsForbidden(r.List(ctx, &coord.LeaseList{})) {
		t.Fatal("reader permissions too broad")
	}
	return r
}
