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

package workload

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/clientcmd"
	config "k8s.io/client-go/tools/clientcmd/api"
	kcpv1 "sigs.k8s.io/cluster-api/api/controlplane/kubeadm/v1beta2"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
)

const (
	sampleCluster = "sample"
	admin         = sampleCluster + "-admin"
	contextName   = admin + "@" + sampleCluster
	privateValue  = "private-test-sentinel"
)

type fixture struct {
	owner    clusterv1.Cluster
	infra    infrav1.ZStackCluster
	kcp      kcpv1.KubeadmControlPlane
	secret   corev1.Secret
	config   config.Config
	scheme   *runtime.Scheme
	requests atomic.Int32
}

type material struct {
	key            *ecdsa.PrivateKey
	cert           *x509.Certificate
	crtPEM, keyPEM []byte
}

func issue(t *testing.T, ca *material, usage x509.ExtKeyUsage) material {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("test key")
	}
	spec := &x509.Certificate{SerialNumber: big.NewInt(int64(usage) + 1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature}
	if ca == nil {
		spec.IsCA = true
		spec.KeyUsage |= x509.KeyUsageCertSign
		ca = &material{key: key, cert: spec}
	} else {
		spec.ExtKeyUsage = []x509.ExtKeyUsage{usage}
		spec.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, spec, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatal("test certificate")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal("test certificate")
	}
	private, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal("test private key")
	}
	return material{key: key, cert: cert, crtPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), keyPEM: pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: private})}
}

func newFixture(t *testing.T, handler http.HandlerFunc) *fixture {
	t.Helper()
	return apiFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.RequestURI != "/api/v1/nodes" {
			t.Error("unexpected request path")
		}
		handler(w, r)
	})
}

func apiFixture(t *testing.T, handler http.HandlerFunc) *fixture {
	t.Helper()
	f := &fixture{scheme: runtime.NewScheme()}
	if corev1.AddToScheme(f.scheme) != nil || clusterv1.AddToScheme(f.scheme) != nil || kcpv1.AddToScheme(f.scheme) != nil || infrav1.AddToScheme(f.scheme) != nil {
		t.Fatal("test scheme")
	}
	ca := issue(t, nil, 0)
	server := issue(t, &ca, x509.ExtKeyUsageServerAuth)
	identity := issue(t, &ca, x509.ExtKeyUsageClientAuth)
	listener := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.requests.Add(1)
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "" || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			t.Error("unexpected workload request")
		}
		handler(w, r)
	}))
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	listener.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
		Certificates: []tls.Certificate{{Certificate: [][]byte{server.cert.Raw}, PrivateKey: server.key}}}
	listener.StartTLS()
	t.Cleanup(listener.Close)
	address := netip.MustParseAddrPort(listener.Listener.Addr().String())
	const ns = "team"
	f.owner.ObjectMeta = metav1.ObjectMeta{Namespace: ns, Name: sampleCluster, UID: "cluster-uid"}
	f.owner.Spec.ControlPlaneEndpoint = clusterv1.APIEndpoint{Host: address.Addr().String(), Port: int32(address.Port())}
	f.owner.Spec.ControlPlaneRef = clusterv1.ContractVersionedObjectReference{APIGroup: kcpv1.GroupVersion.Group, Kind: kcpKind, Name: "plane"}
	f.owner.Spec.InfrastructureRef = clusterv1.ContractVersionedObjectReference{APIGroup: infrav1.GroupVersion.Group, Kind: "ZStackCluster", Name: "infra"}
	owner := metav1.OwnerReference{APIVersion: clusterv1.GroupVersion.String(), Kind: "Cluster", Name: sampleCluster, UID: f.owner.UID}
	f.infra.ObjectMeta = metav1.ObjectMeta{Namespace: ns, Name: f.owner.Spec.InfrastructureRef.Name, UID: "infra-uid", OwnerReferences: []metav1.OwnerReference{owner}}
	f.infra.Spec.ControlPlaneEndpoint = &f.owner.Spec.ControlPlaneEndpoint
	f.kcp.ObjectMeta = metav1.ObjectMeta{Namespace: ns, Name: f.owner.Spec.ControlPlaneRef.Name, UID: "kcp-uid", OwnerReferences: []metav1.OwnerReference{owner},
		Labels: map[string]string{clusterv1.ClusterNameLabel: sampleCluster}}
	f.secret.ObjectMeta = metav1.ObjectMeta{Namespace: ns, Name: sampleCluster + "-kubeconfig", UID: "secret-uid",
		Labels: map[string]string{clusterv1.ClusterNameLabel: sampleCluster}, OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(&f.kcp, kcpv1.GroupVersion.WithKind(kcpKind))}}
	f.secret.Type = clusterv1.ClusterSecretType
	f.config = config.Config{CurrentContext: contextName,
		Clusters:  map[string]*config.Cluster{sampleCluster: {Server: listener.URL, CertificateAuthorityData: ca.crtPEM}},
		AuthInfos: map[string]*config.AuthInfo{admin: {ClientCertificateData: identity.crtPEM, ClientKeyData: identity.keyPEM}},
		Contexts:  map[string]*config.Context{contextName: {Cluster: sampleCluster, AuthInfo: admin}}}
	return f
}

func (f *fixture) reader(t *testing.T) Reader {
	t.Helper()
	data, err := clientcmd.Write(f.config)
	if err != nil {
		t.Fatal("test kubeconfig serialization")
	}
	f.secret.Data = map[string][]byte{"value": data}
	return Reader{Management: fake.NewClientBuilder().WithScheme(f.scheme).WithObjects(&f.owner, &f.infra, &f.kcp, &f.secret).Build(),
		Authorize: func(context.Context, *clusterv1.Cluster, *infrav1.ZStackCluster) error { return nil }}
}

func TestNodeList(t *testing.T) {
	const partial = `{"kind":"NodeList","apiVersion":"v1","metadata":{"resourceVersion":"1","continue":"page"},"items":[]}`
	const complete = `{"kind":"NodeList","apiVersion":"v1","metadata":{"resourceVersion":"1"},"items":[{"metadata":{"name":"first"}},{"metadata":{"name":"second"}}]}`
	t.Setenv("HTTPS_PROXY", "http://proxy.invalid")
	for _, tc := range []struct {
		name, body string
		status     int
		valid      bool
	}{
		{"complete", complete, 200, true}, {"partial", partial, 200, false}, {"redirect", complete, 302, false}, {"invalid", privateValue, 200, false},
		{"missing items", `{"kind":"NodeList","apiVersion":"v1","metadata":{"resourceVersion":"1"}}`, 200, false}, {"denied", privateValue, 403, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Location", "/private")
				w.WriteHeader(tc.status)
				_, _ = fmt.Fprint(w, tc.body)
			})
			nodes, err := f.reader(t).Nodes(t.Context(), &f.owner, &f.infra)
			if f.requests.Load() != 1 {
				t.Fatal("unexpected requests")
			}
			if tc.valid {
				if err != nil || len(nodes) != 2 || nodes[1].Name != "second" {
					t.Fatal("incomplete list")
				}
			} else if err != ErrUnavailable || nodes != nil {
				t.Fatal("unsafe failure")
			}
		})
	}
}

func TestUntrustedKubeconfig(t *testing.T) {
	f := newFixture(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected request") })
	for name, mutate := range map[string]func(*config.Cluster, *config.AuthInfo){
		"endpoint":         func(c *config.Cluster, _ *config.AuthInfo) { c.Server += "/private" },
		"tls":              func(c *config.Cluster, _ *config.AuthInfo) { c.InsecureSkipTLSVerify = true },
		"proxy":            func(c *config.Cluster, _ *config.AuthInfo) { c.ProxyURL = "https://proxy.invalid" },
		"server name":      func(c *config.Cluster, _ *config.AuthInfo) { c.TLSServerName = privateValue },
		"ca file":          func(c *config.Cluster, _ *config.AuthInfo) { c.CertificateAuthority = privateValue },
		"foreign ca":       func(c *config.Cluster, _ *config.AuthInfo) { c.CertificateAuthorityData = issue(t, nil, 0).crtPEM },
		"certificate file": func(_ *config.Cluster, a *config.AuthInfo) { a.ClientCertificate = privateValue },
		"key file":         func(_ *config.Cluster, a *config.AuthInfo) { a.ClientKey = privateValue },
		"token":            func(_ *config.Cluster, a *config.AuthInfo) { a.Token = privateValue },
		"token file":       func(_ *config.Cluster, a *config.AuthInfo) { a.TokenFile = privateValue },
		"exec":             func(_ *config.Cluster, a *config.AuthInfo) { a.Exec = &config.ExecConfig{Command: privateValue} },
		"auth provider": func(_ *config.Cluster, a *config.AuthInfo) {
			a.AuthProvider = &config.AuthProviderConfig{Name: privateValue}
		},
		"impersonation": func(_ *config.Cluster, a *config.AuthInfo) { a.Impersonate = privateValue },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := f.config.DeepCopy()
			mutate(candidate.Clusters[sampleCluster], candidate.AuthInfos[admin])
			data, err := clientcmd.Write(*candidate)
			if err != nil {
				t.Fatal("test input")
			}
			if cfg, err := clientTLS(data, sampleCluster, f.config.Clusters[sampleCluster].Server); cfg != nil || err != ErrUnavailable || strings.Contains(err.Error(), privateValue) {
				t.Fatal("unsafe configuration or raw error")
			}
		})
	}
}

func TestOwnerChain(t *testing.T) {
	for name, modify := range map[string]func(*fixture){
		"stale KCP":              func(f *fixture) { f.kcp.UID = "replaced-kcp" },
		"stale cluster":          func(f *fixture) { f.kcp.OwnerReferences[0].UID = "replaced" },
		"wrong label":            func(f *fixture) { f.secret.Labels = nil },
		"user secret":            func(f *fixture) { f.secret.Type = corev1.SecretTypeOpaque },
		"uncontrolled":           func(f *fixture) { f.secret.OwnerReferences[0].Controller = nil },
		"stale infra":            func(f *fixture) { f.infra.OwnerReferences[0].UID = "replaced" },
		"wrong cluster endpoint": func(f *fixture) { f.infra.Spec.ControlPlaneEndpoint = nil },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, func(http.ResponseWriter, *http.Request) { t.Error("unauthorized request") })
			modify(f)
			if nodes, err := f.reader(t).Nodes(t.Context(), &f.owner, &f.infra); nodes != nil || err != ErrUnavailable {
				t.Fatal("unverified ownership")
			}
		})
	}
}

func TestUntrustedServer(t *testing.T) {
	f := newFixture(t, func(http.ResponseWriter, *http.Request) { t.Error("request escaped TLS validation") })
	reader := f.reader(t)
	data, err := reader.credentials(t.Context(), &f.owner)
	if err != nil {
		t.Fatal("fixture credential")
	}
	cfg, err := clientTLS(data, sampleCluster, f.config.Clusters[sampleCluster].Server)
	if err != nil {
		t.Fatal("fixture TLS")
	}
	cfg.RootCAs = x509.NewCertPool()
	cfg.RootCAs.AddCert(issue(t, nil, 0).cert)
	if nodes, err := newAPI(cfg, f.owner.Spec.ControlPlaneEndpoint).list(t.Context()); err != ErrUnavailable || nodes != nil || f.requests.Load() != 0 {
		t.Fatal("foreign server trusted")
	}
}

func TestReadExternalEndpoint(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `{"kind":"NodeList","apiVersion":"v1","metadata":{"resourceVersion":"1"},"items":[]}`)
	})
	f.infra.Spec.EndpointPolicy = infrav1.EndpointExternal
	f.infra.Spec.ControlPlaneEndpoint = nil
	if _, err := f.reader(t).Nodes(t.Context(), &f.owner, &f.infra); err == nil || f.requests.Load() != 0 {
		t.Fatal("missing binding")
	}
	f.infra.Annotations = map[string]string{infrav1.ClusterBindingAnnotation: "checked-by-authorizer"}
	if _, err := f.reader(t).Nodes(t.Context(), &f.owner, &f.infra); err != nil || f.requests.Load() != 1 {
		t.Fatal("unreachable external endpoint")
	}
	f.infra.Spec.ControlPlaneEndpoint = &f.owner.Spec.ControlPlaneEndpoint
	if _, err := f.reader(t).Nodes(t.Context(), &f.owner, &f.infra); err == nil || f.requests.Load() != 1 {
		t.Fatal("copied endpoint")
	}
}
