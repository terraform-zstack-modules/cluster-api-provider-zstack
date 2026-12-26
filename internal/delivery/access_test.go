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

package delivery

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	auth "k8s.io/api/authentication/v1"
	authz "k8s.io/api/authorization/v1"
	core "k8s.io/api/core/v1"
	rbac "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	certutil "k8s.io/client-go/util/cert"
	kcpv1 "sigs.k8s.io/cluster-api/api/controlplane/kubeadm/v1beta2"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/cluster-api/util/kubeconfig"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
)

func mustAccess(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// Unlike default envtest, kubeadm uses one cluster CA for server and client
// authentication. Exercise the pinned CAPI generator against a real API server.
type workloadAuth struct {
	ca     *x509.Certificate
	key    *ecdsa.PrivateKey
	server *envtest.APIServer
}

func (a workloadAuth) Start() error { return nil }
func (a workloadAuth) Stop() error  { return nil }
func (a workloadAuth) Configure(dir string, args *envtest.Arguments) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	raw, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	spec := &x509.Certificate{SerialNumber: big.NewInt(22), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	crt, err := x509.CreateCertificate(rand.Reader, spec, a.ca, &key.PublicKey, a.key)
	if err != nil {
		return err
	}
	for name, block := range map[string]*pem.Block{
		"apiserver.crt": {Type: testPEM, Bytes: crt}, "apiserver.key": {Type: "EC PRIVATE KEY", Bytes: raw},
		"workload-ca.crt": {Type: testPEM, Bytes: a.ca.Raw},
	} {
		if err = os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(block), 0600); err != nil {
			return err
		}
	}
	a.server.CA = pem.EncodeToMemory(&pem.Block{Type: testPEM, Bytes: a.ca.Raw})
	args.Set("client-ca-file", filepath.Join(dir, "workload-ca.crt"))
	return nil
}
func (a workloadAuth) AddUser(_ envtest.User, base *rest.Config) (*rest.Config, error) {
	cfg, err := kubeconfig.New("bootstrap", base.Host, a.ca, a.key)
	if err != nil {
		return nil, err
	}
	base.KeyData = cfg.AuthInfos["bootstrap-admin"].ClientKeyData
	base.CertData = cfg.AuthInfos["bootstrap-admin"].ClientCertificateData
	return base, nil
}

func startAccess(t *testing.T, e *envtest.Environment) (client.Client, *rest.Config, types.UID) {
	t.Helper()
	cfg, err := e.Start()
	mustAccess(t, err)
	t.Cleanup(func() {
		if err := e.Stop(); err != nil {
			t.Error(err)
		}
	})
	api := accessClient(t, cfg)
	ns := core.Namespace{}
	mustAccess(t, api.Get(t.Context(), client.ObjectKey{Name: metav1.NamespaceSystem}, &ns))
	return api, cfg, ns.UID
}

func accessClient(t *testing.T, cfg *rest.Config) client.Client {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, clusterv1.AddToScheme, kcpv1.AddToScheme, infra.AddToScheme} {
		mustAccess(t, add(scheme))
	}
	api, err := client.New(cfg, client.Options{Scheme: scheme})
	mustAccess(t, err)
	return api
}

func accessManagement(t *testing.T) (client.Client, *rest.Config, types.UID) {
	t.Helper()
	cache, err := exec.CommandContext(t.Context(), "go", "list", "-m", "-f", "{{.Dir}}", "sigs.k8s.io/cluster-api").Output()
	mustAccess(t, err)
	crd := func(dir, name string) string {
		return filepath.Join(strings.TrimSpace(string(cache)), dir, "config/crd/bases", name+".yaml")
	}
	return startAccess(t, &envtest.Environment{UseExistingCluster: new(false), ErrorIfCRDPathMissing: true,
		CRDDirectoryPaths: []string{"../../config/crd/bases", crd("core", "cluster.x-k8s.io_clusters"), crd("core", "cluster.x-k8s.io_machinedeployments"),
			crd("bootstrap/kubeadm", "bootstrap.cluster.x-k8s.io_kubeadmconfigtemplates"), crd("controlplane/kubeadm", "controlplane.cluster.x-k8s.io_kubeadmcontrolplanes")}})
}

func launchWorkload(t *testing.T) (workloadAuth, *rest.Config, types.UID) {
	t.Helper()
	env := &envtest.Environment{UseExistingCluster: new(false)}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mustAccess(t, err)
	ca, err := certutil.NewSelfSignedCACert(certutil.Config{CommonName: "workload"}, key)
	mustAccess(t, err)
	a := workloadAuth{ca, key, env.ControlPlane.GetAPIServer()}
	a.server.Authn = a
	_, cfg, uid := startAccess(t, env)
	return a, cfg, uid
}

const testPEM = "CERTIFICATE"
const accessCanary = "private-response-for-audit"

func provisionAccess(t *testing.T, api client.Client, namespace, name string, mgmt types.UID) (AccessGrant, []byte) {
	t.Helper()
	ctx := t.Context()
	a, cfg, uid := launchWorkload(t)
	cfg.Host = strings.TrimSuffix(cfg.Host, "/")
	r, approval := accessExamples(t)
	r.Namespace, r.Name = namespace, name
	ip := netip.MustParseAddrPort(strings.TrimPrefix(cfg.Host, "https://"))
	r.Endpoint.Host, r.Endpoint.Port = ip.Addr().String(), int32(ip.Port())
	mustAccess(t, api.Create(ctx, &core.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}}))
	owner := &clusterv1.Cluster{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name}}
	owner.Spec.ControlPlaneEndpoint = clusterv1.APIEndpoint{Host: r.Endpoint.Host, Port: r.Endpoint.Port}
	owner.Spec.ControlPlaneRef = clusterv1.ContractVersionedObjectReference{APIGroup: kcpv1.GroupVersion.Group, Kind: kcpKind, Name: name + "-cp"}
	owner.Spec.InfrastructureRef = clusterv1.ContractVersionedObjectReference{APIGroup: infra.GroupVersion.Group, Kind: infraKind, Name: name}
	mustAccess(t, api.Create(ctx, owner))
	ref := metav1.OwnerReference{Kind: clusterKind, Name: name, UID: owner.UID, APIVersion: clusterv1.GroupVersion.String()}
	z := &infra.ZStackCluster{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, Annotations: map[string]string{"test": "access"}, OwnerReferences: []metav1.OwnerReference{ref}},
		Spec: infra.ZStackClusterSpec{Project: r.Project, Platform: infra.PlatformCloud, NetworkID: r.Network.ID, ConnectionSecret: r.ConnectionSecret, EndpointPolicy: infra.EndpointManaged}}
	mustAccess(t, api.Create(ctx, z))
	checkBound(t, api, r, approval, Submission{ClusterUID: owner.UID})
	kcp := &kcpv1.KubeadmControlPlane{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name + "-cp", OwnerReferences: []metav1.OwnerReference{ref}, Labels: map[string]string{clusterv1.ClusterNameLabel: name}}}
	kcp.Spec.Version = r.KubernetesVersion
	kcp.Spec.MachineTemplate.Spec.InfrastructureRef = clusterv1.ContractVersionedObjectReference{Kind: "ZStackMachineTemplate", APIGroup: infra.GroupVersion.Group, Name: "template"}
	mustAccess(t, api.Create(ctx, kcp))
	material, err := kubeconfig.New(name, cfg.Host, a.ca, a.key)
	mustAccess(t, err)
	raw, err := clientcmd.Write(*material)
	mustAccess(t, err)
	secret := kubeconfig.GenerateSecretWithOwner(client.ObjectKeyFromObject(owner), append(raw, []byte("\n# "+accessCanary+"\n")...), *metav1.NewControllerRef(kcp, kcpv1.GroupVersion.WithKind(kcpKind)))
	mustAccess(t, api.Create(ctx, secret))
	return AccessGrant{AccessRequest: AccessRequest{Kind: "workload", Tenant: namespace, Namespace: namespace, Name: name, Project: r.Project, ClusterUID: owner.UID},
		ManagementUID: mgmt, InfrastructureUID: z.UID, KCPUID: kcp.UID, SecretUID: secret.UID, ConnectionID: approval.ConnectionID, Server: cfg.Host,
		CASHA256: digest(cfg.CAData), SystemUID: uid, ValidUntil: time.Now().Add(time.Hour)}, cfg.CAData
}

func accessExamples(t *testing.T) (Request, Approvals) {
	var r Request
	var a Approvals
	mustAccess(t, json.Unmarshal(fromDisk(t, "testdata/request.json"), &r))
	mustAccess(t, json.Unmarshal(fromDisk(t, "testdata/approvals.json"), &a))
	return r, a
}

type exactReader struct {
	client.Client
	secretReads int
}

func (c *exactReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*core.Secret); ok {
		c.secretReads++
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

func restricted(t *testing.T, api client.Client, cfg *rest.Config, g *AccessGrant) (*exactReader, *rbac.RoleBinding) {
	t.Helper()
	ctx := t.Context()
	sa := &core.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: g.Namespace, Name: "access"}}
	mustAccess(t, api.Create(ctx, sa))
	g.Principal = "system:serviceaccount:" + g.Namespace + ":" + sa.Name
	g.PrincipalUID = string(sa.UID)
	token := &auth.TokenRequest{}
	mustAccess(t, api.SubResource("token").Create(ctx, sa, token))
	role := &rbac.Role{ObjectMeta: metav1.ObjectMeta{Namespace: g.Namespace, Name: sa.Name}}
	for _, v := range []struct{ group, resource, name string }{
		{capiGroup, "clusters", g.Name}, {infra.GroupVersion.Group, "zstackclusters", g.Name}, {kcpv1.GroupVersion.Group, "kubeadmcontrolplanes", g.Name + "-cp"}, {"", "secrets", g.Name + "-kubeconfig"},
	} {
		role.Rules = append(role.Rules, rbac.PolicyRule{Verbs: []string{"get"}, APIGroups: []string{v.group}, Resources: []string{v.resource}, ResourceNames: []string{v.name}})
	}
	mustAccess(t, api.Create(ctx, role))
	rb := &rbac.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: g.Namespace, Name: sa.Name}, RoleRef: rbac.RoleRef{APIGroup: rbac.GroupName, Kind: "Role", Name: role.Name},
		Subjects: []rbac.Subject{{Kind: "ServiceAccount", Namespace: g.Namespace, Name: sa.Name}}}
	mustAccess(t, api.Create(ctx, rb))
	limited := rest.AnonymousClientConfig(cfg)
	limited.BearerToken = token.Status.Token
	limitedAPI := &exactReader{Client: accessClient(t, limited)}
	waitForAccess(t, limitedAPI, *g, true)
	return limitedAPI, rb
}

// Wait for the API server's RBAC informer, without touching the Secret.
func waitForAccess(t *testing.T, api client.Client, g AccessGrant, allowed bool) {
	t.Helper()
	mustAccess(t, wait.PollUntilContextTimeout(t.Context(), 50*time.Millisecond, 5*time.Second, true, func(ctx context.Context) (bool, error) {
		check := &authz.SelfSubjectAccessReview{}
		check.Spec.ResourceAttributes = &authz.ResourceAttributes{Namespace: g.Namespace, Resource: "secrets", Name: g.Name + "-kubeconfig", Verb: "get"}
		if err := api.Create(ctx, check); err != nil {
			return false, err
		}
		return check.Status.Allowed == allowed && check.Status.EvaluationError == "", nil
	}))
}

func TestAccess(t *testing.T) {
	ctx := t.Context()
	api, cfg, uid := accessManagement(t)
	a, ca := provisionAccess(t, api, "team-a", "demo", uid)
	other, foreign := provisionAccess(t, api, "team-b", "demo", uid)
	sa, rb := restricted(t, api, cfg, &a)
	var events []AccessEvent
	grant := a
	broker := AccessBroker{API: sa, Management: ManagementTarget{Server: cfg.Host, SystemUID: uid, CASHA256: digest(cfg.CAData)}, CA: ca,
		Grant: func() (AccessGrant, error) { return grant, nil },
		Audit: func(e AccessEvent) error { events = append(events, e); return nil }}
	var buf bytes.Buffer
	mustAccess(t, broker.Download(ctx, a.AccessRequest, &buf))
	if sa.secretReads != 2 || len(events) != 2 || events[0].Result != "Authorized" || events[1].Result != "Delivered" || events[0].ID != events[1].ID || bytes.Contains(buf.Bytes(), []byte(accessCanary)) {
		t.Fatal("invalid access sequence")
	}
	workloadConfig, err := clientcmd.RESTConfigFromKubeConfig(buf.Bytes())
	mustAccess(t, err)
	clientA := accessClient(t, workloadConfig)
	var ns core.Namespace
	mustAccess(t, clientA.Get(ctx, client.ObjectKey{Name: metav1.NamespaceSystem}, &ns))
	if ns.UID != a.SystemUID {
		t.Fatal("wrong target")
	}
	// Even with the other server's CA, the client identity must not work.
	for target, roots := range map[string][]byte{other.Server: foreign, cfg.Host: cfg.CAData} {
		copyCfg := rest.CopyConfig(workloadConfig)
		copyCfg.Host = target
		copyCfg.CAData = roots
		if accessClient(t, copyCfg).Get(ctx, client.ObjectKey{Name: metav1.NamespaceSystem}, &core.Namespace{}) == nil {
			t.Fatal("cross-cluster access")
		}
	}
	reject := func(b AccessBroker, r AccessRequest, early bool) {
		t.Helper()
		reads := b.API.(*exactReader)
		before, previous := reads.secretReads, len(events)
		buf.Reset()
		if err := b.Download(ctx, r, &buf); !errors.Is(err, ErrAccessDenied) || buf.Len() != 0 || len(events) <= previous || events[len(events)-1].Result != "Denied" || early && before != reads.secretReads {
			t.Fatal("leak or unrecorded refusal")
		}
	}
	for _, change := range []func(*AccessRequest){
		func(r *AccessRequest) { r.Tenant = other.Tenant }, func(r *AccessRequest) { r.Kind = "management" }, func(r *AccessRequest) { r.ClusterUID = other.ClusterUID },
		func(r *AccessRequest) { r.Namespace = other.Namespace }, func(r *AccessRequest) { r.Project = accessCanary },
	} {
		r := a.AccessRequest
		change(&r)
		reject(broker, r, true)
	}
	for _, change := range []func(*AccessGrant){
		func(g *AccessGrant) { g.PrincipalUID = accessCanary }, func(g *AccessGrant) { g.ConnectionID = accessCanary },
		func(g *AccessGrant) { g.InfrastructureUID = other.InfrastructureUID }, func(g *AccessGrant) { g.KCPUID = other.KCPUID },
		func(g *AccessGrant) { g.ValidUntil = time.Time{} }, func(g *AccessGrant) { g.Server = cfg.Host }, func(g *AccessGrant) { g.SystemUID = uid },
	} {
		grant = a
		change(&grant)
		reject(broker, a.AccessRequest, true)
	}
	grant = a
	grant.SecretUID = other.SecretUID
	reject(broker, a.AccessRequest, false)
	grant = a
	grant.SystemUID = other.SystemUID
	reject(broker, a.AccessRequest, false)
	grant = a
	bad := broker
	bad.CA = foreign
	grant.CASHA256 = other.CASHA256
	reject(bad, a.AccessRequest, false)
	grant = a
	bad = broker
	bad.Audit = func(e AccessEvent) error { events = append(events, e); return errors.New(accessCanary) }
	reject(bad, a.AccessRequest, false)
	grant = other
	grant.Principal, grant.PrincipalUID = a.Principal, a.PrincipalUID
	bad = broker
	bad.CA = foreign
	reject(bad, other.AccessRequest, true)
	second, _ := restricted(t, api, cfg, &other)
	bad.API = second
	grant = other
	buf.Reset()
	mustAccess(t, bad.Download(ctx, other.AccessRequest, &buf))
	if buf.Len() == 0 || second.secretReads != 2 {
		t.Fatal("second account not exercised")
	}
	grant = a
	grant.Principal, grant.PrincipalUID = other.Principal, other.PrincipalUID
	bad.CA = ca
	reject(bad, a.AccessRequest, true)
	grant = a
	// The same approval cannot be replayed after local revocation, even if
	// the authorization event was already durably acknowledged.
	bad = broker
	bad.Audit = func(e AccessEvent) error {
		events = append(events, e)
		if e.Result == "Authorized" {
			grant.ValidUntil = time.Time{}
		}
		return nil
	}
	reject(bad, a.AccessRequest, false)
	grant = a
	// The API must not use a positive cache after a credential is withdrawn.
	var secret core.Secret
	mustAccess(t, api.Get(ctx, client.ObjectKey{Namespace: a.Namespace, Name: a.Name + "-kubeconfig"}, &secret))
	original := secret.Data["value"]
	secret.Data["value"] = []byte(accessCanary)
	mustAccess(t, api.Update(ctx, &secret))
	reject(broker, a.AccessRequest, false)
	secret.Data["value"] = original
	mustAccess(t, api.Update(ctx, &secret))
	mustAccess(t, api.Delete(ctx, rb))
	waitForAccess(t, sa, a, false)
	reject(broker, a.AccessRequest, true)
	b, err := json.Marshal(events)
	mustAccess(t, err)
	for _, s := range []string{accessCanary, "PRIVATE KEY", "certificate-authority-data", a.Principal, string(a.ClusterUID)} {
		if bytes.Contains(b, []byte(s)) {
			t.Fatal("sensitive audit data")
		}
	}
}
