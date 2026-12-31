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

package autoprobe_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	auth "k8s.io/api/authentication/v1"
	authz "k8s.io/api/authorization/v1"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientscheme "k8s.io/client-go/kubernetes/scheme"
	config "k8s.io/client-go/tools/clientcmd/api/v1"
	kcp "sigs.k8s.io/cluster-api/api/controlplane/kubeadm/v1beta2"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/cni"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/readiness"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/readiness/probe"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
)

func sum(raw []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) }

type principal struct {
	client.Client
	name  string
	reads int
}

func (p *principal) Create(_ context.Context, obj client.Object, _ ...client.CreateOption) error {
	switch o := obj.(type) {
	case *auth.SelfSubjectReview:
		o.Status.UserInfo = auth.UserInfo{Username: p.name, UID: p.name + "-id"}
	case *authz.SelfSubjectAccessReview:
		attr := o.Spec.ResourceAttributes
		o.Status.Allowed = attr != nil && attr.Name != "" && attr.Verb == "get"
	default:
		return delivery.ErrAccessDenied
	}
	return nil
}
func (p *principal) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*core.Secret); ok {
		p.reads++
	}
	return p.Client.Get(ctx, key, obj, opts...)
}

const (
	management = "management"
	alice      = "alice"
	team       = "team"
	demo       = "demo"
	brokerName = "system:serviceaccount:management:reader"
)

func meta(ns, name string) metav1.ObjectMeta {
	return metav1.ObjectMeta{Name: name, Namespace: ns, UID: types.UID(name + "-uid"),
		ResourceVersion: "1", Generation: 1}
}
func site(t *testing.T, version string) []client.Object {
	ns := &core.Namespace{ObjectMeta: meta("", team), Status: core.NamespaceStatus{Phase: core.NamespaceActive}}
	ns.Labels = map[string]string{core.LabelMetadataName: team}
	cred := &core.Secret{ObjectMeta: meta(management, "credential")}
	ca := &core.Secret{ObjectMeta: meta(management, "ca")}
	ref := func(o client.Object) infra.SiteReference {
		return infra.SiteReference{Name: o.GetName(), UID: string(o.GetUID())}
	}
	id := &infra.ZStackClusterIdentity{ObjectMeta: meta("", "connection"), Spec: infra.ZStackClusterIdentitySpec{
		Platform: infra.PlatformCloud, Endpoint: "https://cloud.invalid", Credential: ref(cred),
		CA: ref(ca), CAResourceVersion: "1"}}
	policy := &infra.ZStackResourcePolicy{ObjectMeta: meta("", "policy"), Spec: infra.ZStackResourcePolicySpec{
		NamespaceSelector: ref(ns), IdentityRef: ref(id), Project: team, Enabled: true,
		AddressPool: "192.0.2.0/24",
		ValidUntil:  metav1.NewTime(time.Now().Add(time.Hour)), KubernetesVersion: version}}
	owner, err := json.Marshal(webhook.RequestOwner{Principal: alice, PrincipalUID: "alice-id",
		ConnectionID: string(id.UID), PolicyUID: string(policy.UID)})
	if err != nil {
		t.Fatal(err)
	}
	req := &infra.ZStackClusterRequest{ObjectMeta: meta(team, demo), Spec: infra.ZStackClusterRequestSpec{
		PolicyRef: policy.Name, IdentityRef: id.Name, KubernetesVersion: version}}
	req.Annotations = map[string]string{infra.RequestOwnerAnnotation: string(owner)}
	return []client.Object{ns, cred, ca, id, policy, req}
}

func fixture(t *testing.T, target probe.Target, m delivery.ManagementTarget,
	a cni.Authority) (readiness.Access, delivery.AccessRequest) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientscheme.AddToScheme, capi.AddToScheme,
		kcp.AddToScheme, infra.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	req := delivery.AccessRequest{Kind: "workload", Name: demo, Namespace: team, Project: team,
		Tenant: team, ClusterUID: target.ClusterUID}
	objs := append(site(t, target.Version), material(t, target, a)...)
	api := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
	g := delivery.AccessGrant{AccessRequest: req, Principal: brokerName,
		PrincipalUID: brokerName + "-id", Platform: infra.PlatformCloud,
		ManagementUID: m.SystemUID, InfrastructureUID: "demo-uid", KCPUID: "demo-cp-uid",
		SecretUID:    "demo-kubeconfig-uid",
		ConnectionID: "connection-uid", Server: target.Server, CASHA256: sum(a.CA),
		SystemUID: target.SystemUID, ValidUntil: time.Now().Add(time.Hour)}
	calls := 0
	return readiness.Access{Caller: &principal{Client: api, name: alice},
		Reader: &principal{Client: api, name: brokerName},
		Site:   webhook.SiteReader{API: api, SystemNamespace: management}, Management: m, CA: a.CA,
		Lookup: func(context.Context, types.UID) (readiness.Registration, error) {
			calls++
			if calls%2 == 0 {
				g.ValidUntil = g.ValidUntil.In(time.FixedZone("other", -7200))
			}
			return readiness.Registration{RequestUID: "demo-uid", Source: g}, nil
		}, Audit: func(delivery.AccessEvent) error { return nil }}, req
}

func material(t *testing.T, target probe.Target, a cni.Authority) []client.Object {
	ep := netip.MustParseAddrPort(strings.TrimPrefix(target.Server, "https://"))
	c := &capi.Cluster{ObjectMeta: meta(team, demo)}
	c.UID = target.ClusterUID
	c.Spec.ControlPlaneEndpoint = capi.APIEndpoint{Host: ep.Addr().String(), Port: int32(ep.Port())}
	c.Spec.InfrastructureRef = capi.ContractVersionedObjectReference{
		Kind: "ZStackCluster", Name: demo, APIGroup: infra.GroupVersion.Group}
	c.Spec.ControlPlaneRef = capi.ContractVersionedObjectReference{
		Kind: "KubeadmControlPlane", Name: "demo-cp", APIGroup: kcp.GroupVersion.Group}
	z := &infra.ZStackCluster{ObjectMeta: meta(team, demo), Spec: infra.ZStackClusterSpec{
		Platform: infra.PlatformCloud, Project: team, NetworkID: "network",
		ControlPlaneEndpoint: &c.Spec.ControlPlaneEndpoint,
		EndpointPolicy:       infra.EndpointManaged}}
	owned := []metav1.OwnerReference{{APIVersion: capi.GroupVersion.String(), Kind: "Cluster",
		Name: c.Name, UID: c.UID}}
	z.OwnerReferences = owned
	binding, err := (cluster.Binding{Endpoint: c.Spec.ControlPlaneEndpoint,
		Policy: z.Spec.EndpointPolicy, ReservationID: "vip",
		Key: network.Key{ClusterUID: string(c.UID), NetworkID: z.Spec.NetworkID, Scope: contracts.Scope{
			Project: team, Namespace: team, Platform: contracts.Cloud,
			ConnectionID: "connection-uid"}}}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	z.Annotations = map[string]string{infra.ClusterBindingAnnotation: binding}
	cp := &kcp.KubeadmControlPlane{ObjectMeta: meta(team, "demo-cp")}
	cp.OwnerReferences = owned
	cp.Labels = map[string]string{capi.ClusterNameLabel: demo}
	secret := &core.Secret{ObjectMeta: meta(team, "demo-kubeconfig"), Type: capi.ClusterSecretType}
	secret.Labels = cp.Labels
	secret.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(cp,
		kcp.GroupVersion.WithKind("KubeadmControlPlane"))}
	raw, err := json.Marshal(config.Config{Kind: "Config", APIVersion: "v1", CurrentContext: "demo-admin@demo",
		Clusters: []config.NamedCluster{{Name: demo, Cluster: config.Cluster{Server: target.Server,
			CertificateAuthorityData: a.CA}}},
		AuthInfos: []config.NamedAuthInfo{{Name: "demo-admin", AuthInfo: config.AuthInfo{
			ClientCertificateData: a.Certificate, ClientKeyData: a.Key}}},
		Contexts: []config.NamedContext{{Name: "demo-admin@demo",
			Context: config.Context{Cluster: demo, AuthInfo: "demo-admin"}}}})
	if err != nil {
		t.Fatal(err)
	}
	secret.Data = map[string][]byte{"value": raw}
	return []client.Object{c, z, cp, secret}
}

func TestDenied(t *testing.T) {
	ctx := t.Context()
	m := delivery.ManagementTarget{Server: "https://192.0.2.1:6443", SystemUID: management,
		CASHA256: sum([]byte(management))}
	target := probe.Target{Server: "https://192.0.2.2:6443", ClusterUID: "cluster",
		SystemUID: "workload", Version: "v1.37.4"}
	a, r := fixture(t, target, m, cni.Authority{CA: []byte("invalid")})
	reader := a.Reader.(*principal)
	count := 0
	a.Audit = func(e delivery.AccessEvent) error {
		if e.Result == "Denied" {
			count++
		}
		return nil
	}
	var out bytes.Buffer
	for _, mutate := range []func(*delivery.AccessRequest){
		func(r *delivery.AccessRequest) { r.Project = "other" },
		func(r *delivery.AccessRequest) { r.ClusterUID = "replacement" },
		func(r *delivery.AccessRequest) { r.Tenant = "foreign" },
		func(r *delivery.AccessRequest) { a.Caller.(*principal).name = "mallory" },
	} {
		req := r
		mutate(&req)
		if a.Download(ctx, req, &out) == nil || out.Len() != 0 || reader.reads != 0 {
			t.Fatal("unauthorized read")
		}
	}
	if count != 4 {
		t.Fatal("missing denial audit")
	}
	a.Caller.(*principal).name = alice
	if a.Download(ctx, r, &out) == nil || out.Len() != 0 || reader.reads != 1 {
		t.Fatal("expected pinned read, invalid certificate", reader.reads)
	}
}
