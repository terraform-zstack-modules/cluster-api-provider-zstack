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
	"errors"
	"path/filepath"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
)

func TestSiteOrigin(t *testing.T) {
	for _, origin := range []string{"https://cloud.example.invalid", "https://192.0.2.1:8443", "https://[2001:db8::1]:443"} {
		if !trustedOrigin(origin) {
			t.Errorf("rejected %q", origin)
		}
	}
	for _, origin := range []string{"", "http://cloud.invalid", "https://user@cloud.invalid", "https://cloud.invalid/", "https://cloud.invalid?", "https://cloud.invalid#", "https://cloud.invalid:65536", "https://cloud.invalid:", "https://0.0.0.0"} {
		if trustedOrigin(origin) {
			t.Errorf("accepted %q", origin)
		}
	}
}

type duringRead struct {
	client.Reader
	onSecret func()
}

func (r *duringRead) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*metav1.PartialObjectMetadata); ok && r.onSecret != nil {
		r.onSecret()
		r.onSecret = nil
	}
	return r.Reader.Get(ctx, key, obj, opts...)
}

// The API server supplies UIDs, generations, protected Namespace labels,
// Secret revisions and actual RBAC responses. Do not use an existing cluster.
func TestSiteAuthorization(t *testing.T) {
	env := envtest.Environment{UseExistingCluster: new(false), CRDDirectoryPaths: []string{filepath.Join("..", "..", "config", "crd", "bases")}, ErrorIfCRDPathMissing: true}
	env.ControlPlane.GetAPIServer().Configure().Set("authorization-mode", "RBAC")
	cfg, err := env.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := env.Stop(); err != nil {
			t.Error(err)
		}
	})
	scheme := runtime.NewScheme()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(corev1.AddToScheme(scheme))
	must(infrav1.AddToScheme(scheme))
	ctx := t.Context()
	api, err := client.New(cfg, client.Options{Scheme: scheme})
	must(err)
	team := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team-a"}}
	other := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team-b", Labels: map[string]string{"team": "team-a"}}}
	site := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "operator-system"}}
	for _, ns := range []*corev1.Namespace{team, other, site} {
		must(api.Create(ctx, ns))
	}
	newSecret := func(name string) *corev1.Secret {
		secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: site.Name, Name: name}}
		must(api.Create(ctx, secret))
		return secret
	}
	ref := func(obj client.Object) infrav1.SiteReference {
		return infrav1.SiteReference{Name: obj.GetName(), UID: string(obj.GetUID())}
	}
	cred, ca := newSecret("platform"), newSecret("trust")
	id := &infrav1.ZStackClusterIdentity{ObjectMeta: metav1.ObjectMeta{Name: "cloud"}, Spec: infrav1.ZStackClusterIdentitySpec{
		Platform: infrav1.PlatformCloud, Endpoint: "https://cloud.example.invalid", ServerVersion: "5.5.31", Credential: ref(cred), CA: ref(ca), CAResourceVersion: ca.ResourceVersion,
	}}
	must(api.Create(ctx, id))
	now := time.Now().UTC().Truncate(time.Second)
	policy := &infrav1.ZStackResourcePolicy{ObjectMeta: metav1.ObjectMeta{Name: "project-a"}, Spec: infrav1.ZStackResourcePolicySpec{
		IdentityRef: ref(id), NamespaceSelector: ref(team), Project: "demo", AccountUUID: "11111111111111111111111111111111",
		NetworkID: "22222222222222222222222222222222", ImageID: "33333333333333333333333333333333",
		KubernetesVersion: "v1.37.4", NodeQuota: 4, EndpointMode: "ExternalTCP", AddressPool: "192.0.2.16/28", Retirement: "Delay", AllowStopStart: true, Enabled: true, ValidUntil: metav1.NewTime(now.Add(time.Hour)),
	}}
	must(api.Create(ctx, policy))
	reader := SiteReader{API: api, SystemNamespace: site.Name}
	plain := &infrav1.ZStackClusterIdentity{ObjectMeta: metav1.ObjectMeta{Name: "private"}, Spec: id.Spec}
	plain.Spec.Endpoint = "http://172.16.0.1:8080"
	plain.Spec.CA = infrav1.SiteReference{}
	plain.Spec.CAResourceVersion = ""
	plain.Spec.AllowInsecureHTTP = true
	for name, mutate := range map[string]func(*infrav1.ZStackClusterIdentitySpec){
		"implicit":   func(s *infrav1.ZStackClusterIdentitySpec) { s.AllowInsecureHTTP = false },
		"public":     func(s *infrav1.ZStackClusterIdentitySpec) { s.Endpoint = "http://192.0.2.1:80" },
		"mixed":      func(s *infrav1.ZStackClusterIdentitySpec) { s.CA = ref(ca); s.CAResourceVersion = ca.ResourceVersion },
		"missing-ca": func(s *infrav1.ZStackClusterIdentitySpec) { s.Endpoint = id.Spec.Endpoint; s.AllowInsecureHTTP = false },
	} {
		bad := plain.DeepCopy()
		mutate(&bad.Spec)
		if err := api.Create(ctx, bad); !apierrors.IsInvalid(err) {
			t.Fatalf("%s: wanted invalid identity, got %v", name, err)
		}
	}
	must(api.Create(ctx, plain))
	privatePolicy := &infrav1.ZStackResourcePolicy{ObjectMeta: metav1.ObjectMeta{Name: "private-project"}, Spec: policy.Spec}
	privatePolicy.Spec.IdentityRef = ref(plain)
	must(api.Create(ctx, privatePolicy))
	grant, err := reader.Resolve(ctx, team.Name, plain.Name, privatePolicy.Name, now)
	must(err)
	if !grant.Identity.AllowInsecureHTTP || grant.Binding.ConnectionID != string(plain.UID) {
		t.Fatal("missing protected HTTP identity")
	}
	resolve := func() SiteBinding {
		t.Helper()
		grant, err := reader.Resolve(ctx, team.Name, id.Name, policy.Name, now)
		must(err)
		if grant.Binding.ConnectionID != string(id.UID) {
			t.Fatal("incorrect catalog identity")
		}
		return grant.Binding
	}
	denied := func(err error) {
		t.Helper()
		if !errors.Is(err, ErrSiteDenied) {
			t.Fatalf("wanted a redacted denial, got %v", err)
		}
	}
	prior := resolve()
	for _, ns := range []string{other.Name, site.Name, "absent"} {
		_, err := reader.Resolve(ctx, ns, id.Name, policy.Name, now)
		denied(err)
	}
	_, err = reader.Resolve(ctx, team.Name, id.Name, policy.Name, policy.Spec.ValidUntil.Time)
	denied(err)
	for _, username := range []string{"tenant-a", "tenant-b"} {
		identity, err := env.AddUser(envtest.User{Name: username}, nil)
		must(err)
		tenant, err := client.New(identity.Config(), client.Options{Scheme: scheme})
		must(err)
		spoof := other.DeepCopy()
		spoof.Labels[corev1.LabelMetadataName] = team.Name
		for _, obj := range []client.Object{spoof, id, policy, cred, ca} {
			if err := tenant.Update(ctx, obj.DeepCopyObject().(client.Object)); !apierrors.IsForbidden(err) {
				t.Fatalf("%s updating %T: %v", username, obj, err)
			}
		}
	}
	redirected := id.DeepCopy()
	redirected.Spec.Endpoint = "https://other.example.invalid"
	if err := api.Update(ctx, redirected); !apierrors.IsInvalid(err) {
		t.Fatalf("backend redirect: %v", err)
	}
	retarget := policy.DeepCopy()
	retarget.Spec.NamespaceSelector = ref(other)
	if err := api.Update(ctx, retarget); !apierrors.IsInvalid(err) {
		t.Fatalf("reassignment: %v", err)
	}

	cred.Data = map[string][]byte{"test": []byte("rotated")}
	must(api.Update(ctx, cred))
	denied(reader.Revalidate(ctx, team.Name, id.Name, policy.Name, now, prior))
	fresh := resolve()
	must(reader.Revalidate(ctx, team.Name, id.Name, policy.Name, now, fresh))
	racing := reader
	racing.API = &duringRead{Reader: api, onSecret: func() {
		policy.Spec.Enabled = false
		must(api.Update(ctx, policy))
	}}
	denied(racing.Revalidate(ctx, team.Name, id.Name, policy.Name, now, fresh))
	denied(reader.Revalidate(ctx, team.Name, id.Name, policy.Name, now, fresh))
	policy.Spec.Enabled = true
	must(api.Update(ctx, policy))
	denied(reader.Revalidate(ctx, team.Name, id.Name, policy.Name, now, fresh))
	latest := resolve()
	must(api.Delete(ctx, cred))
	replacement := newSecret(cred.Name)
	_, err = reader.Resolve(ctx, team.Name, id.Name, policy.Name, now)
	denied(err)
	must(api.Delete(ctx, id))
	recreated := &infrav1.ZStackClusterIdentity{ObjectMeta: metav1.ObjectMeta{Name: id.Name}, Spec: id.Spec}
	recreated.Spec.Credential = ref(replacement)
	must(api.Create(ctx, recreated))
	_, err = reader.Resolve(ctx, team.Name, id.Name, policy.Name, now)
	denied(err)
	must(api.Delete(ctx, policy))
	renewed := &infrav1.ZStackResourcePolicy{ObjectMeta: metav1.ObjectMeta{Name: policy.Name}, Spec: policy.Spec}
	renewed.Spec.IdentityRef = ref(recreated)
	must(api.Create(ctx, renewed))
	denied(reader.Revalidate(ctx, team.Name, id.Name, policy.Name, now, latest))
	next, err := reader.Resolve(ctx, team.Name, id.Name, policy.Name, now)
	must(err)
	if next.Binding.ConnectionID == prior.ConnectionID {
		t.Fatal("reused identity after recreation")
	}
	ca.Data = map[string][]byte{"test": []byte("changed-trust")}
	must(api.Update(ctx, ca))
	_, err = reader.Resolve(ctx, team.Name, id.Name, policy.Name, now)
	denied(err)
}
