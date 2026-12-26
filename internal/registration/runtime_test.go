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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
)

type fixture struct {
	Store
	g       grant
	owner   clusterv1.Cluster
	infra   infrav1.ZStackCluster
	machine clusterv1.Machine
	vm      infrav1.ZStackMachine
	first   c.Operation
	req     identity.Request
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	raw, err := os.ReadFile("testdata/registration.json")
	var d document
	if err != nil || json.Unmarshal(raw, &d) != nil {
		t.Fatal("invalid sample")
	}
	g := d.Grants[0]
	if _, err = d.lookup(g.ClusterUID); err == nil {
		t.Fatal("example must not authorize a live session")
	}
	g.ValidUntil = time.Now().Add(time.Hour).UTC()
	f := &fixture{g: g}
	f.Path = filepath.Join(t.TempDir(), "registration.json")
	f.Reader = fake.NewClientBuilder().Build()
	f.FirstCreate = func(_ context.Context, _ client.Reader, key network.Key, host string) (c.Operation, error) {
		if key != g.key() || host != g.Reservation.Host {
			t.Fatal("incorrect reservation lookup")
		}
		return f.first, nil
	}
	f.owner.ObjectMeta = metav1.ObjectMeta{Namespace: g.Namespace, Name: g.ClusterName, UID: types.UID(g.ClusterUID)}
	f.owner.Spec.InfrastructureRef.Name = "infra"
	f.owner.Spec.ClusterNetwork.Pods.CIDRBlocks = []string{g.Reservation.PodCIDR}
	f.owner.Spec.ClusterNetwork.Services.CIDRBlocks = []string{g.Reservation.ServiceCIDR}
	f.infra.ObjectMeta = metav1.ObjectMeta{Namespace: g.Namespace, Name: "infra", UID: types.UID(g.InfrastructureUID)}
	f.infra.Spec = infrav1.ZStackClusterSpec{Platform: infrav1.PlatformCloud, Project: g.Project, ConnectionSecret: g.Credential, NetworkID: g.NetworkID, EndpointPolicy: infrav1.EndpointManaged}
	f.machine.Namespace = g.Namespace
	f.machine.Spec.ClusterName = g.ClusterName
	f.machine.Spec.Version = g.Evidence.Kubernetes
	f.machine.Spec.InfrastructureRef.Name = "child"
	f.vm.Namespace, f.vm.Name = g.Namespace, "child"
	f.vm.Spec.MachineParameters = infrav1.MachineParameters{NetworkID: g.NetworkID, ImageID: g.ImageID, OfferingID: g.Worker.OfferingID, RootDiskGiB: g.Worker.RootDiskGiB}
	f.req = identity.Request{Namespace: g.Namespace, Platform: c.Cloud, Project: g.Project, NetworkID: g.NetworkID, ConnectionSecret: client.ObjectKey{Namespace: g.Namespace, Name: g.Credential}}
	return f
}

func (f *fixture) write(t *testing.T) {
	t.Helper()
	data, err := json.Marshal(document{Version: 1, Grants: []grant{f.g}})
	if err != nil || os.WriteFile(f.Path+".new", data, 0400) != nil || os.Rename(f.Path+".new", f.Path) != nil {
		t.Fatal("failed to publish fixture")
	}
}

func (f *fixture) check(ctx context.Context) (context.Context, error) {
	return f.CheckMachine(ctx, &f.owner, &f.infra, &f.machine, &f.vm)
}

func TestRegistrationReload(t *testing.T) {
	f := newFixture(t)
	if _, err := f.check(t.Context()); err == nil {
		t.Fatal("missing registration granted")
	}
	f.write(t)
	ctx, err := f.check(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Authorize(t.Context(), f.req); err == nil {
		t.Fatal("unscoped caller")
	}
	reg, err := f.Authorize(ctx, f.req)
	if err != nil || reg.Scope != f.g.scope() || reg.CA.Name != f.g.CA {
		t.Fatal("unexpected authorization")
	}
	other := reg.Scope
	other.ConnectionID = "foreign"
	f.req.Bound = &other
	if _, err = f.Authorize(ctx, f.req); err == nil {
		t.Fatal("foreign binding accepted")
	}
	f.req.Bound = nil
	profile := f.profile(ctx, reg.Scope, f.g.AccountUUID, f.g.NetworkID)
	if !profile.ProtectedBindings || len(profile.APIs) != 6 || profile.MaxBootstrapBytes != f.g.Evidence.MaxBootstrapBytes {
		t.Fatal("capability evidence lost")
	}
	for _, apis := range profile.APIs {
		for _, name := range apis {
			if !strings.HasPrefix(name, "org.zstack.header.") || !strings.HasSuffix(name, "Msg") {
				t.Fatal("not a Java message name")
			}
		}
	}
	if f.profile(ctx, reg.Scope, "foreign", f.g.NetworkID).ProtectedBindings {
		t.Fatal("foreign account")
	}
	f.g.ImageID = f.g.NetworkID
	f.write(t)
	if _, err = f.Authorize(ctx, f.req); err == nil {
		t.Fatal("old context crossed a grant replacement")
	}
	if _, err = f.check(t.Context()); err == nil {
		t.Fatal("old image accepted")
	}
}

func TestFirstBinding(t *testing.T) {
	f := newFixture(t)
	f.write(t)
	ctx, err := f.CheckCluster(t.Context(), &f.owner, &f.infra)
	if err != nil {
		t.Fatal(err)
	}
	r, reason := f.Resolve(ctx, f.g.key())
	if reason != c.NoFailure || r.FirstCreate != (c.Operation{}) || r.Endpoint != f.g.endpoint() {
		t.Fatal("preflight waited for first machine")
	}
	f.first = c.Operation{Binding: c.Binding{Scope: f.g.scope(), ClusterUID: f.g.ClusterUID, MachineUID: "first", VMUUID: strings.Repeat("f", 32)}, ID: "create", Action: c.Create}
	r, reason = f.Resolve(ctx, f.g.key())
	if reason != c.NoFailure || r.FirstCreate != f.first {
		t.Fatal("durable first intent unavailable")
	}
	f.first.Binding.ClusterUID = "another"
	if _, reason = f.Resolve(ctx, f.g.key()); reason != c.Conflict {
		t.Fatal("foreign first machine")
	}
}

func TestDeny(t *testing.T) {
	for name, modify := range map[string]func(*fixture){
		"scope":               func(f *fixture) { f.owner.Namespace = "elsewhere" },
		"recreated":           func(f *fixture) { f.owner.UID = "new" },
		"infrastructure uid":  func(f *fixture) { f.infra.UID = "replacement" },
		"version":             func(f *fixture) { f.machine.Spec.Version = "v1.37.0" },
		"cidr":                func(f *fixture) { f.owner.Spec.ClusterNetwork.Pods.CIDRBlocks = nil },
		"network":             func(f *fixture) { f.vm.Spec.NetworkID = f.g.ImageID },
		"image":               func(f *fixture) { f.vm.Spec.ImageID = f.g.NetworkID },
		"offering":            func(f *fixture) { f.vm.Spec.OfferingID = f.g.ControlPlane.OfferingID },
		"mixed sizing":        func(f *fixture) { f.vm.Spec.CPU = 2 },
		"role":                func(f *fixture) { f.machine.Labels = map[string]string{clusterv1.MachineControlPlaneLabel: ""} },
		"expired":             func(f *fixture) { f.g.ValidUntil = time.Now().Add(-time.Minute) },
		"route":               func(f *fixture) { f.g.Reservation.RouteVerified = false },
		"overlap":             func(f *fixture) { f.g.Reservation.ManagementCIDR = f.g.Reservation.NodeCIDR },
		"untrusted ownership": func(f *fixture) { f.g.Evidence.ProtectedBindings = false },
		"delivery":            func(f *fixture) { f.g.Evidence.DeliveryVerified = false },
		"isolation":           func(f *fixture) { f.g.Evidence.MetadataIsolated = false },
		"import":              func(f *fixture) { f.g.Evidence.ImportVerified = false },
		"http":                func(f *fixture) { f.g.Endpoint = "http://cloud.example.invalid" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			modify(f)
			f.write(t)
			if _, err := f.check(t.Context()); err != identity.ErrAccessDenied {
				t.Fatal("invalid authorization")
			}
		})
	}
}

func TestRejectUntrustedDocument(t *testing.T) {
	f := newFixture(t)
	d := document{Version: 1, Grants: []grant{f.g}}
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"version", "Version", "unexpected"} {
		data := append([]byte(`{"`+key+`":1,`), raw[1:]...)
		f.Path = filepath.Join(t.TempDir(), "invalid")
		if os.WriteFile(f.Path, data, 0400) != nil {
			t.Fatal("write")
		}
		if _, err = f.check(t.Context()); err == nil {
			t.Fatal("unknown or duplicate field")
		}
	}
	f.write(t)
	if os.Chmod(f.Path, 0600) != nil {
		t.Fatal("mode")
	}
	if _, err = f.check(t.Context()); err == nil {
		t.Fatal("writable registration")
	}
	d.Grants = append(d.Grants, f.g)
	if _, err = d.lookup(f.g.ClusterUID); err == nil {
		t.Fatal("duplicate registration")
	}
}

func TestRegisteredObserver(t *testing.T) {
	f := newFixture(t)
	g := f.g
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch strings.TrimPrefix(r.Method+" "+r.URL.Path, "GET /zstack/v1/") {
		case "PUT /zstack/v1/accounts/users/login":
			_, _ = fmt.Fprintf(w, `{"inventory":{"uuid":%q,"accountUuid":%q,"userUuid":%q}}`, strings.Repeat("9", 32), g.AccountUUID, strings.Repeat("6", 32))
		case "PUT /zstack/v1/accounts/permissions/actions":
			permissions := map[string]string{}
			for _, names := range requiredAPIs() {
				for _, n := range names {
					permissions[n] = "Allow"
				}
			}
			if err := json.NewEncoder(w).Encode(map[string]any{"inventory": permissions}); err != nil {
				t.Error("permission response")
			}
		case "l3-networks":
			_, _ = fmt.Fprintf(w, `{"inventories":[{"uuid":%[1]q,"state":"Enabled","networkServices":[
 {"l3NetworkUuid":%[1]q,"networkServiceProviderUuid":"demo","networkServiceType":"DHCP"},
 {"l3NetworkUuid":%[1]q,"networkServiceProviderUuid":"demo","networkServiceType":"Userdata"}]}]}`, g.NetworkID)
		case "l3-networks/ip-ranges":
			_, _ = fmt.Fprintf(w, `{"inventories":[{"l3NetworkUuid":%q,"ipVersion":4,"networkCidr":%q,"startIp":"192.0.2.2","endIp":"192.0.2.250","gateway":"192.0.2.1"}]}`, g.NetworkID, g.Reservation.NodeCIDR)
		case "l3-networks/" + g.NetworkID + "/ip/" + g.Reservation.Host + "/availability":
			_, _ = fmt.Fprint(w, `{"available":true}`)
		default:
			t.Error("unexpected Cloud request")
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer srv.Close()
	f.g.Endpoint = srv.URL
	f.write(t)
	secret := func(name, key string, data []byte) *corev1.Secret {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: g.Namespace, Name: name, UID: types.UID(name)}, Data: map[string][]byte{key: data}}
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	f.Reader = fake.NewClientBuilder().WithObjects(secret(g.CA, "ca.crt", ca), secret(g.Credential, "credentials", []byte(`{"accountName":"demo","userName":"synthetic","password":"synthetic"}`))).Build()
	pool, err := f.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	observer := cluster.Observer{CheckCluster: f.CheckCluster, Authorize: f.Authorize, Sessions: pool}
	got := observer.Observe(t.Context(), &f.owner, &f.infra)
	if got.Binding == nil || got.Binding.Key != g.key() || got.Binding.Endpoint != g.endpoint() {
		t.Fatal(got.Reason)
	}
}

func TestControlPlaneGrant(t *testing.T) {
	f := newFixture(t)
	f.write(t)
	f.machine.Labels = map[string]string{clusterv1.MachineControlPlaneLabel: ""}
	f.vm.Spec.OfferingID = f.g.ControlPlane.OfferingID
	f.vm.Spec.RootDiskGiB = f.g.ControlPlane.RootDiskGiB
	if _, err := f.check(t.Context()); err != nil {
		t.Fatal("first control plane should not wait for a journal")
	}
	f.infra.Spec.EndpointPolicy = infrav1.EndpointExternal
	if _, err := f.check(t.Context()); err == nil {
		t.Fatal("managed grant used for external endpoint")
	}
}

func TestConflictingRelease(t *testing.T) {
	f := newFixture(t)
	alternate := f.g
	alternate.ClusterUID = "second-cluster"
	alternate.ClusterName = "second"
	alternate.InfrastructureUID = "second-infrastructure"
	alternate.Reservation.Host = "192.0.2.25"
	alternate.Reservation.ID = "second-reservation"
	d := document{Version: 1, Grants: []grant{f.g, alternate}}
	if _, err := d.lookup(f.g.ClusterUID); err != nil {
		t.Fatal("distinct reservations rejected")
	}
	d.Grants[1].Evidence.ImageDigest = "sha256:" + strings.Repeat("e", 64)
	if _, err := d.lookup(f.g.ClusterUID); err == nil {
		t.Fatal("ambiguous image import")
	}
}

func TestRetirementRequiresCurrentPolicy(t *testing.T) {
	const delayMode = "Delay"
	f := newFixture(t)
	f.machine.UID = "machine-a"
	b := c.Binding{Scope: f.g.scope(), ClusterUID: f.g.ClusterUID, MachineUID: "machine-a", VMUUID: strings.Repeat("a", 32)}
	f.write(t)
	ctx, err := f.check(t.Context())
	if err != nil || f.AuthorizeRetirement(ctx, b) != c.Denied {
		t.Fatal("implicit recycle grant")
	}
	f.g.Retirement = recyclePolicy{Mode: delayMode, DedicatedRoot: true, RetentionVerified: true, NoManagedBackends: true}
	f.write(t)
	if f.AuthorizeRetirement(ctx, b) != c.Denied {
		t.Fatal("old claim reused")
	}
	ctx, err = f.check(t.Context())
	if err != nil || f.AuthorizeRetirement(ctx, b) != c.Allowed {
		t.Fatal("missing explicit grant")
	}
	foreign := b
	foreign.ClusterUID = "different"
	if f.AuthorizeRetirement(ctx, foreign) != c.Denied {
		t.Fatal("incorrect owner accepted")
	}
	for _, policy := range []recyclePolicy{{"Direct", true, true, true}, {delayMode, false, true, true}, {delayMode, true, false, true}, {delayMode, true, true, false}} {
		f.g.Retirement = policy
		f.write(t)
		if f.AuthorizeRetirement(ctx, b) != c.Denied {
			t.Fatal("revocation ignored")
		}
		fresh, err := f.check(t.Context())
		if err != nil || f.AuthorizeRetirement(fresh, b) != c.Denied {
			t.Fatal("incomplete recycle policy accepted")
		}
	}
}
