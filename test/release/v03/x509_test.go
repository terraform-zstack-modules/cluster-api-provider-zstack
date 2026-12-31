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

package v03

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	auth "k8s.io/api/authentication/v1"
	core "k8s.io/api/core/v1"
	rbac "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/asn1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
)

const (
	team     = "team-a"
	other    = "team-b"
	tenant   = "candidate-tenant"
	certType = "CERTIFICATE"
)

// This CA belongs exclusively to the throwaway control plane. All user keys
// stay in memory. The tenant has no privileged organization or group.
type testCA struct {
	ca  *x509.Certificate
	key *ecdsa.PrivateKey
}

func (*testCA) Start() error { return nil }
func (*testCA) Stop() error  { return nil }

func (a *testCA) Configure(dir string, args *envtest.Arguments) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	a.key = key
	a.ca = &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ephemeral-test"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	raw, err := x509.CreateCertificate(rand.Reader, a.ca, a.ca, &key.PublicKey, key)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "tenant-ca.crt")
	args.Set("client-ca-file", path)
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: certType, Bytes: raw}), 0600)
}

func (a *testCA) AddUser(user envtest.User, base *rest.Config) (*rest.Config, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	subject := pkix.Name{CommonName: user.Name, Organization: user.Groups}
	if user.Name == tenant {
		subject.ExtraNames = []pkix.AttributeTypeAndValue{{Type: asn1.X509UID(), Value: "synthetic-user-uid"}}
	}
	spec := &x509.Certificate{SerialNumber: serial, Subject: subject, NotBefore: time.Now().Add(-time.Minute),
		NotAfter: time.Now().Add(15 * time.Minute), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	data, err := x509.CreateCertificate(rand.Reader, spec, a.ca, &key.PublicKey, a.key)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	cfg := rest.CopyConfig(base)
	cfg.CertData = pem.EncodeToMemory(&pem.Block{Type: certType, Bytes: data})
	cfg.KeyData = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	return cfg, nil
}

// This is an authentication, schema and RBAC check, not a webhook or VM test.
func TestTenantUID(t *testing.T) {
	g := NewWithT(t)
	ctx := t.Context()
	const root = "../../../config/"
	env := &envtest.Environment{UseExistingCluster: new(false), ErrorIfCRDPathMissing: true,
		CRDDirectoryPaths: []string{root + "crd/bases/infrastructure.cluster.x-k8s.io_zstackclusterrequests.yaml"}}
	env.ControlPlane.GetAPIServer().Authn = &testCA{}
	cfg, err := env.Start()
	g.Expect(err).NotTo(HaveOccurred())
	t.Cleanup(func() {
		if e := env.Stop(); e != nil {
			t.Error(e)
		}
	})
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{core.AddToScheme, auth.AddToScheme,
		rbac.AddToScheme, infra.AddToScheme} {
		g.Expect(add(scheme)).To(Succeed())
	}
	opts := client.Options{Scheme: scheme}
	admin, err := client.New(cfg, opts)
	g.Expect(err).NotTo(HaveOccurred())
	for _, ns := range []string{team, other} {
		g.Expect(admin.Create(ctx, &core.Namespace{ObjectMeta: meta.ObjectMeta{Name: ns}})).To(Succeed())
	}
	load := func(path string, v any) {
		t.Helper()
		raw, e := os.ReadFile(root + path)
		g.Expect(e).NotTo(HaveOccurred())
		g.Expect(yaml.UnmarshalStrict(raw, v)).To(Succeed())
	}
	var role rbac.Role
	load("rbac/request_submitter_role.yaml", &role)
	role.Namespace = team
	g.Expect(admin.Create(ctx, &role)).To(Succeed())
	g.Expect(admin.Create(ctx, &rbac.RoleBinding{ObjectMeta: meta.ObjectMeta{Name: role.Name, Namespace: team},
		RoleRef:  rbac.RoleRef{Kind: "Role", APIGroup: rbac.GroupName, Name: role.Name},
		Subjects: []rbac.Subject{{Kind: "User", APIGroup: rbac.GroupName, Name: tenant}}})).To(Succeed())
	as := func(name, uid string) client.Client {
		t.Helper()
		user, e := env.AddUser(envtest.User{Name: name}, nil)
		g.Expect(e).NotTo(HaveOccurred())
		api, e := client.New(user.Config(), opts)
		g.Expect(e).NotTo(HaveOccurred())
		review := &auth.SelfSubjectReview{}
		g.Expect(api.Create(ctx, review)).To(Succeed())
		g.Expect(review.Status.UserInfo.Username).To(Equal(name))
		g.Expect(review.Status.UserInfo.UID).To(Equal(uid))
		return api
	}
	api := as(tenant, "synthetic-user-uid")
	unbound := as("only-cn", "")
	var req infra.ZStackClusterRequest
	load("samples/request-cloud.yaml", &req)
	g.Expect(apierrors.IsForbidden(unbound.Create(ctx, req.DeepCopy()))).To(BeTrue())
	copyReq := req.DeepCopy()
	copyReq.Namespace = other
	g.Expect(apierrors.IsForbidden(api.Create(ctx, copyReq))).To(BeTrue())
	g.Expect(apierrors.IsForbidden(api.Get(ctx, client.ObjectKeyFromObject(&req), &core.Secret{}))).To(BeTrue())
	g.Eventually(func() error { return api.Create(ctx, &req) }).WithTimeout(10 * time.Second).Should(Succeed())
	g.Expect(req.UID).NotTo(BeEmpty())
	for _, count := range []int32{3, 1} {
		base := req.DeepCopy()
		req.Spec.WorkerReplicas = count
		g.Expect(api.Patch(ctx, &req, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{}))).To(Succeed())
		g.Expect(req.Spec.WorkerReplicas).To(Equal(count))
	}
	g.Expect(api.Delete(ctx, &req, client.Preconditions{UID: &req.UID,
		ResourceVersion: &req.ResourceVersion})).To(Succeed())
}
