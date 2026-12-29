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

package registration

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
)

func externalFixture(t *testing.T, p c.Platform) *fixture {
	t.Helper()
	f := newFixture(t)
	g := &f.g
	g.Platform = p
	g.Policy = infrav1.EndpointExternal
	g.Reservation.StaticIPAllowed = false
	g.Frontend = frontend{ID: "frontend", Listener: "listener", Owner: "network-admin", Grant: "grant", Revision: "r1",
		Reserved: "192.0.2.24/32", IPSAN: g.Reservation.Host, PassThrough: true, NodeReturnRoute: true, HealthRoute: true, ExternalManagement: true}
	g.Evidence.Access = gatewayAccess
	g.Evidence.CleanupMethod = cleanupStopStart
	if p == c.ZSvirt {
		g.Evidence.SDK = "v1.2.0"
		g.Evidence.Server = "1.2.0.62"
	} else {
		g.Evidence.Access = nativeAccess
		g.Evidence.Native = nativeIsolation{UserUUID: strings.Repeat("6", 32), ValidUntil: g.ValidUntil, ReportDigest: "sha256:" + strings.Repeat("f", 64), DefaultReadDisabled: true, CrossTenantDenied: true}
	}
	g.Worker = shape{CPU: 2, MemoryBytes: 4 << 30, RootDiskGiB: 24}
	f.vm.Spec.MachineParameters = infrav1.MachineParameters{ImageID: g.ImageID, NetworkID: g.NetworkID, CPU: 2, MemoryBytes: 4 << 30, RootDiskGiB: 24}
	f.owner.Spec.ControlPlaneEndpoint = g.endpoint()
	f.infra.Spec.Platform = infrav1.Platform(p)
	f.infra.Spec.EndpointPolicy = g.Policy
	f.req.Platform = p
	return f
}

func (f *fixture) writeExternal(t *testing.T) {
	t.Helper()
	data, err := json.Marshal(document{Version: 2, Grants: []grant{f.g}})
	if err != nil || os.WriteFile(f.Path+".new", data, 0400) != nil || os.Rename(f.Path+".new", f.Path) != nil {
		t.Fatal("failed to write external fixture")
	}
}

func TestExternalRegistration(t *testing.T) {
	for _, p := range []c.Platform{c.Cloud, c.ZSvirt} {
		f := externalFixture(t, p)
		f.write(t)
		if _, err := f.check(t.Context()); err == nil {
			t.Fatal("v1 accepted external grant")
		}
		f.writeExternal(t)
		ctx, err := f.check(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		g := f.g
		if _, err = f.Authorize(ctx, f.req); err != nil {
			t.Fatal(err)
		}
		if _, reason := f.Resolve(ctx, g.key()); reason == c.NoFailure {
			t.Fatal("external treated as managed")
		}
		if f.AuthorizeWorkload(ctx, &f.owner, &f.infra) == nil {
			t.Fatal("unbound external workload authorized")
		}
		binding := cluster.Binding{Key: g.key(), Endpoint: g.endpoint(), Policy: g.Policy, ExternalID: g.pin()}
		raw, err := binding.Encode()
		if err != nil {
			t.Fatal(err)
		}
		f.infra.Annotations = map[string]string{infrav1.ClusterBindingAnnotation: raw}
		if f.AuthorizeWorkload(ctx, &f.owner, &f.infra) != nil {
			t.Fatal("bound workload denied")
		}
		f.g.Frontend.Listener = "replacement"
		f.writeExternal(t)
		if _, err = f.check(t.Context()); err == nil {
			t.Fatal("listener substitution")
		}
		if _, err = f.Authorize(ctx, f.req); err == nil {
			t.Fatal("revoked claim reused")
		}
	}
}

func TestNativeIsolation(t *testing.T) {
	f := externalFixture(t, c.Cloud)
	for _, change := range []func(*nativeIsolation){
		func(n *nativeIsolation) { n.DefaultReadDisabled = false },
		func(n *nativeIsolation) { n.CrossTenantDenied = false },
		func(n *nativeIsolation) { n.ValidUntil = n.ValidUntil.Add(-1) },
		func(n *nativeIsolation) { n.ReportDigest = "" },
		func(n *nativeIsolation) { n.UserUUID = "" },
	} {
		g := f.g
		change(&g.Evidence.Native)
		if g.valid(2) {
			t.Fatal("unverified native user")
		}
	}
}

func TestRejectExternal(t *testing.T) {
	for name, change := range map[string]func(*fixture){
		"missing platform":        func(f *fixture) { f.g.Platform = "" },
		"platform substitution":   func(f *fixture) { f.infra.Spec.Platform = infrav1.PlatformCloud },
		"managed":                 func(f *fixture) { f.g.Policy = infrav1.EndpointManaged },
		"first address":           func(f *fixture) { f.g.Reservation.StaticIPAllowed = true },
		"no delegation proof":     func(f *fixture) { f.g.Frontend.ExternalManagement = false },
		"endpoint mismatch":       func(f *fixture) { f.owner.Spec.ControlPlaneEndpoint.Host = "192.0.2.26" },
		"infra endpoint":          func(f *fixture) { f.infra.Spec.ControlPlaneEndpoint = &f.owner.Spec.ControlPlaneEndpoint },
		"provider owned":          func(f *fixture) { f.infra.Status.OwnedEndpointID = "owned" },
		"wrong reserved block":    func(f *fixture) { f.g.Frontend.Reserved = "192.0.2.25/32" },
		"wrong SAN":               func(f *fixture) { f.g.Frontend.IPSAN = "foreign" },
		"missing health":          func(f *fixture) { f.g.Frontend.HealthRoute = false },
		"missing passthrough":     func(f *fixture) { f.g.Frontend.PassThrough = false },
		"foreign SDK":             func(f *fixture) { f.g.Evidence.SDK = "v0.0.10" },
		"native tenant access":    func(f *fixture) { f.g.Evidence.Access = nativeAccess },
		"unsupported hot removal": func(f *fixture) { f.g.Evidence.CleanupMethod = "Hot" },
		"unknown cleanup":         func(f *fixture) { f.g.Evidence.CleanupMethod = "" },
		"mixed sizing":            func(f *fixture) { f.g.Worker.OfferingID = f.g.ControlPlane.OfferingID },
		"wrong CPU":               func(f *fixture) { f.vm.Spec.CPU++ },
	} {
		t.Run(name, func(t *testing.T) {
			f := externalFixture(t, c.ZSvirt)
			change(f)
			f.writeExternal(t)
			if _, err := f.check(t.Context()); err == nil {
				t.Fatal("unverified grant allowed")
			}
		})
	}
}

type platformStub struct {
	cleanup       http.HandlerFunc
	g             grant
	drift, denied atomic.Bool
}

func (s *platformStub) handler(t *testing.T, w http.ResponseWriter, r *http.Request) {
	g := s.g
	if (r.TLS == nil) != g.AllowInsecureHTTP {
		t.Error("unexpected transport")
	}
	const sid = "99999999999999999999999999999999"
	const user = "66666666666666666666666666666666"
	path := strings.TrimPrefix(r.URL.Path, "/zstack/v1/")
	if r.Method == http.MethodPut && path == "accounts/login" && g.Platform == c.ZSvirt {
		_, _ = fmt.Fprintf(w, `{"inventory":{"uuid":%q,"accountUuid":%q}}`, sid, g.AccountUUID)
		return
	}
	if r.Method == http.MethodPut && path == "accounts/users/login" && g.Platform == c.Cloud {
		_, _ = fmt.Fprintf(w, `{"inventory":{"uuid":%q,"accountUuid":%q,"userUuid":%q}}`, sid, g.AccountUUID, user)
		return
	}
	if r.Header.Get("Authorization") != "OAuth "+sid {
		t.Error("incorrect session")
	}
	switch r.Method + " " + path {
	case "DELETE accounts/sessions/" + sid:
		w.WriteHeader(http.StatusNoContent)
	case "GET accounts":
		_, _ = fmt.Fprintf(w, `{"inventories":[{"uuid":%q,"type":"Normal","state":"Enabled"}],"total":1}`, g.AccountUUID)
	case "GET identities/role/policy-actions", "PUT accounts/permissions/actions":
		s.permissions(t, w, r)
	case "GET l3-networks", "GET l3-networks/ip-ranges":
		start := "192.0.2.100"
		if s.drift.Load() {
			start = "192.0.2.10"
		}
		row := fmt.Sprintf(`{"uuid":"77777777777777777777777777777777","l3NetworkUuid":%q,"ipVersion":4,"networkCidr":%q,"startIp":%q,"endIp":"192.0.2.250","gateway":"192.0.2.1","netmask":"255.255.255.0","prefixLen":24}`, g.NetworkID, g.Reservation.NodeCIDR, start)
		if path == "l3-networks" {
			row = fmt.Sprintf(`{"uuid":%[1]q,"state":"Enabled","type":"L3BasicNetwork","ipVersion":4,"system":false,"enableIPAM":true,"category":"Private","ipRanges":[%[2]s],"networkServices":[
 {"l3NetworkUuid":%[1]q,"networkServiceProviderUuid":%[3]q,"networkServiceType":"DHCP"},
 {"l3NetworkUuid":%[1]q,"networkServiceProviderUuid":%[3]q,"networkServiceType":"Userdata"}]}`, g.NetworkID, row, user)
		}
		_, _ = fmt.Fprintf(w, `{"inventories":[%s],"total":1}`, row)
	default:
		if s.cleanup != nil {
			s.cleanup(w, r)
			return
		}
		t.Error("unexpected platform endpoint")
		w.WriteHeader(http.StatusForbidden)
	}
}

func (s *platformStub) permissions(t *testing.T, w http.ResponseWriter, r *http.Request) {
	apis := s.g.apis()
	const cleanup = "org.zstack.header.tag.APIDeleteTagMsg"
	if !slices.Contains(apis[c.BootstrapDeliver], cleanup) {
		t.Error("no removal permission")
	}
	var policy []string
	perms := map[string]string{}
	for _, group := range apis {
		for _, api := range group {
			if s.denied.Load() && api == cleanup {
				continue
			}
			policy = append(policy, strings.TrimPrefix(api, "org.zstack"))
			perms[api] = "Allow"
		}
	}
	var result any = map[string]any{"inventory": perms}
	if s.g.Platform == c.ZSvirt {
		if r.Method != http.MethodGet {
			t.Error("incorrect role query")
		}
		result = map[string]any{"roles": []any{map[string]any{"uuid": s.g.AccountUUID, "type": "Customized"}}, "policies": policy}
	} else if r.Method != http.MethodPut {
		t.Error("incorrect permission query")
	}
	if err := json.NewEncoder(w).Encode(result); err != nil {
		t.Error("permission response")
	}
}

func TestExternalSession(t *testing.T) {
	testSession(t, "")
}

// Bind only on an explicitly selected, isolated test host. The fixture
// exercises both platform adapters over the wire with synthetic credentials.
func TestPrivateHTTPSession(t *testing.T) {
	ip := os.Getenv("CAPZ_HTTP_TEST_BIND")
	if ip == "" {
		t.Skip("set CAPZ_HTTP_TEST_BIND to a private test interface IPv4")
	}
	if !identity.PrivateHTTPOrigin("http://" + ip + ":80") {
		t.Fatal("invalid test address")
	}
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	testSession(t, ip)
}

func testSession(t *testing.T, ip string) {
	for _, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
		t.Run(string(platform), func(t *testing.T) {
			f := externalFixture(t, platform)
			if ip != "" {
				f.g.AllowInsecureHTTP = true
				f.g.CA = ""
			}
			g := f.g
			stub := &platformStub{g: g}
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { stub.handler(t, w, r) })
			var srv *httptest.Server
			if ip == "" {
				srv = httptest.NewTLSServer(handler)
			} else {
				l, err := net.Listen("tcp4", net.JoinHostPort(ip, "0"))
				if err != nil {
					t.Fatal(err)
				}
				srv = &httptest.Server{Listener: l, Config: &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}}
				srv.Start()
			}
			defer srv.Close()
			f.g.Endpoint = srv.URL
			f.writeExternal(t)
			ca, login := f.secrets(srv)
			builder := fake.NewClientBuilder().WithObjects(login)
			if ca != nil {
				builder.WithObjects(ca)
			}
			f.Reader = builder.Build()
			pool, err := f.Sessions()
			if err != nil {
				t.Fatal(err)
			}
			observer := cluster.Observer{CheckCluster: f.CheckCluster, Authorize: f.Authorize, Sessions: pool, External: f.External}
			got := observer.Observe(t.Context(), &f.owner, &f.infra)
			if got.Binding == nil || got.Binding.ExternalID != f.g.pin() || got.Binding.Endpoint != f.g.endpoint() || got.Binding.Key != f.g.key() {
				t.Fatal(got.Reason)
			}
			ctx, err := f.check(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			verify := func(_ context.Context, compute c.Compute) {
				if _, ok := compute.(c.Retirer); !ok {
					t.Error("missing retirement support")
				}
			}
			if err = pool.WithSession(ctx, f.req, verify); err != nil {
				t.Fatal(err)
			}
			if platform == c.Cloud {
				f.g.Evidence.Native.UserUUID = strings.Repeat("8", 32)
				f.writeExternal(t)
				other, err := f.check(t.Context())
				if err != nil || pool.WithSession(other, f.req, verify) != identity.ErrPermissionDenied {
					t.Fatal("unapproved user")
				}
				f.g.Evidence.Native = g.Evidence.Native
				f.writeExternal(t)
			}
			stub.drift.Store(true)
			if err = pool.WithSession(ctx, f.req, verify); err != identity.ErrNetworkUnsupported {
				t.Fatalf("pool drift: %v", err)
			}
			stub.drift.Store(false)
			stub.denied.Store(true)
			if err = pool.WithSession(ctx, f.req, verify); err == nil {
				t.Fatal("missing delete permission")
			}
			if err = pool.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func (f *fixture) secrets(srv *httptest.Server) (*corev1.Secret, *corev1.Secret) {
	g := f.g
	secret := func(name, key string, data []byte) *corev1.Secret {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: g.Namespace, Name: name, UID: types.UID(name)}, Data: map[string][]byte{key: data}}
	}
	var ca *corev1.Secret
	if !g.AllowInsecureHTTP {
		ca = secret(g.CA, "ca.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	}
	cred := `{"accountName":"demo","userName":"synthetic","password":"synthetic"}`
	if g.Platform == c.ZSvirt {
		cred = `{"accountName":"demo","password":"synthetic"}`
	}
	return ca, secret(g.Credential, "credentials", []byte(cred))
}

func TestDualRegistrationExample(t *testing.T) {
	data, err := os.ReadFile("testdata/registration-v2.json")
	var doc document
	if err != nil || json.Unmarshal(data, &doc) != nil || doc.Version != 2 || len(doc.Grants) != 2 {
		t.Fatal("dual example missing")
	}
	for _, g := range doc.Grants {
		if !g.valid(2) {
			t.Fatal("invalid example")
		}
		if _, err = doc.lookup(g.ClusterUID); err == nil {
			t.Fatal("example must expire")
		}
	}
	if doc.Grants[0].conflicts(doc.Grants[1]) {
		t.Fatal("independent registrations refused")
	}
}

func TestLogIsolationRelease(t *testing.T) {
	data, err := os.ReadFile("testdata/registration-v2.json")
	var doc document
	if err != nil || json.Unmarshal(data, &doc) != nil || len(doc.Grants) != 2 {
		t.Fatal("missing audit example")
	}
	for _, demo := range doc.Grants {
		f := externalFixture(t, demo.Platform)
		approved := demo
		approved.ValidUntil = f.g.ValidUntil
		approved.Evidence.Native = f.g.Evidence.Native
		approved.Evidence.LogIsolation.ScannedAt = time.Now().Add(-time.Minute).UTC()
		approved.Evidence.LogIsolation.ValidUntil = f.g.ValidUntil
		f.g = approved
		f.machine.UID = "worker-id"
		f.owner.Name = approved.ClusterName
		f.owner.UID = types.UID(approved.ClusterUID)
		f.infra.UID = types.UID(approved.InfrastructureUID)
		f.infra.Spec.Project = approved.Project
		f.infra.Spec.ConnectionSecret = approved.Credential
		f.infra.Spec.NetworkID = approved.NetworkID
		f.owner.Spec.ControlPlaneEndpoint = approved.endpoint()
		f.machine.Spec.ClusterName = approved.ClusterName
		f.vm.Spec.ImageID = approved.ImageID
		f.vm.Spec.NetworkID = approved.NetworkID
		f.vm.Spec.RootDiskGiB = approved.Worker.RootDiskGiB
		f.g.Retirement = recyclePolicy{Mode: "Delay", DedicatedRoot: true, RetentionVerified: true, NoManagedBackends: true}
		f.writeExternal(t)
		scoped, err := f.check(t.Context())
		b := c.Binding{Scope: approved.scope(), ClusterUID: approved.ClusterUID, MachineUID: string(f.machine.UID), VMUUID: strings.Repeat("d", 32)}
		if err != nil || f.AuthorizeCreate(scoped, b) != c.Allowed {
			t.Fatal("verified write denied")
		}
		for name, mutate := range map[string]func(*evidence){
			"expired":        func(e *evidence) { e.LogIsolation.ValidUntil = time.Now().Add(-time.Second).UTC() },
			"future":         func(e *evidence) { e.LogIsolation.ScannedAt = e.LogIsolation.ValidUntil },
			"leak":           func(e *evidence) { e.LogIsolation.NoSensitiveOutput = false },
			"old version":    func(e *evidence) { e.LogIsolation.Server = "0.9.0" },
			"other platform": func(e *evidence) { e.LogIsolation.Platform = "" },
			"configuration":  func(e *evidence) { e.ConfigurationDigest = e.ImageDigest },
			"platform image": func(e *evidence) { e.PlatformImageDigest = e.ImageDigest },
			"guest image":    func(e *evidence) { e.LogIsolation.ImageID = "other" },
			"missing report": func(e *evidence) { e.LogIsolationDigest = "" },
			"missing scan":   func(e *evidence) { e.LogIsolation = logIsolation{} },
		} {
			f.g.Evidence = approved.Evidence
			mutate(&f.g.Evidence)
			f.writeExternal(t)
			current, err := f.check(t.Context())
			if err != nil || f.AuthorizeCreate(current, b) != c.Denied || f.AuthorizeRetirement(current, b) != c.Allowed ||
				f.AuthorizeCreate(scoped, b) != c.Denied {
				t.Error(name)
			}
		}
	}
}

func TestCloudStopStartRequired(t *testing.T) {
	f := externalFixture(t, c.Cloud)
	f.g.Evidence.Server = "5.5.22.430"
	if !f.g.valid(2) {
		t.Fatal("valid maintenance profile rejected")
	}
	f.g.Evidence.CleanupMethod = "Hot"
	for _, version := range []string{"5.5.22.430", " 5.5.22.430", "5.5.22.430 ", "v5.5.22.430", "5.5.22.0430"} {
		f.g.Evidence.Server = version
		if f.g.valid(2) {
			t.Fatal("accepted unverified hot removal")
		}
	}
}

func TestProjectIsolation(t *testing.T) {
	for _, p := range []c.Platform{c.Cloud, c.ZSvirt} {
		g := externalFixture(t, p).g
		other := g
		other.ClusterName, other.ClusterUID, other.InfrastructureUID = "peer", "peer-cluster", "peer-infra"
		other.Reservation.Host, other.Reservation.ID = "192.0.2.26", "second-reservation"
		other.Frontend.ID, other.Frontend.IPSAN, other.Frontend.Reserved = "second-front", other.Reservation.Host, "192.0.2.26/32"
		check := func(want bool) {
			t.Helper()
			doc := document{Version: 2, Grants: []grant{g, other}}
			if _, err := doc.lookup(g.ClusterUID); (err == nil) != want {
				t.Errorf("%s: project %s, same account %t, same secret %t, want allowed %t", p, other.Project, other.AccountUUID == g.AccountUUID, other.Credential == g.Credential, want)
			}
		}
		check(true)
		other.Project, other.Tenant = "other-project", "other-tenant"
		check(false)
		other.Credential = "other-secret"
		check(false)
		other.AccountUUID = strings.Repeat("b", 32)
		check(true)
		other.Credential = g.Credential
		check(false)
	}
}
