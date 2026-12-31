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

package gateway

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

const gatewayNS = "capz-lab-gateway"
const probeNS = "capz-lab-probe"

func gatewayRBAC(t *testing.T, plain bool) (client.Client, client.Client, client.Client) {
	t.Helper()
	ctx := t.Context()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	env := &envtest.Environment{UseExistingCluster: new(false)}
	cfg, err := env.Start()
	must(err)
	t.Cleanup(func() {
		if err := env.Stop(); err != nil {
			t.Error(err)
		}
	})
	admin, err := client.New(cfg, client.Options{})
	must(err)
	const ns = gatewayNS
	const journal = probeNS
	for _, n := range []string{ns, journal} {
		must(admin.Create(ctx, &core.Namespace{ObjectMeta: metav1.ObjectMeta{Name: n}}))
	}
	var rendered unstructured.UnstructuredList
	render := exec.CommandContext(ctx, "python3", "-B", "../../../test/integration/gateway-grants/deploy.py", "server")
	render.Stdin = strings.NewReader(`{"namespace":"capz-lab-gateway","probeJournal":"capz-lab-probe",
 "image":"gateway@sha256:` + strings.Repeat("a", 64) + `","platformIPs":["10.1.0.10"],
 "allowInsecureHTTP":` + strconv.FormatBool(plain) + `,"platformPort":443,"apiIPs":["10.3.0.1"],"apiPorts":[443],"dnsIPs":["10.3.0.2"]}`)
	raw, err := render.Output()
	must(err)
	must(json.Unmarshal(raw, &rendered))
	for i := range rendered.Items {
		row := &rendered.Items[i]
		switch row.GetKind() {
		case "Role", "RoleBinding", "ServiceAccount":
			must(admin.Create(ctx, row))
		}
	}
	as := func(name string) client.Client {
		user, e := env.AddUser(envtest.User{Name: "system:serviceaccount:" + ns + ":" + name}, nil)
		must(e)
		api, e := client.New(user.Config(), client.Options{})
		must(e)
		return api
	}
	return admin, as("site-gateway"), as("gateway-probe")
}

// TestGatewayRBAC uses a real, disposable Kubernetes API and the rendered roles.
// The platform servers are synthetic. No Pods or network policies are applied.
func TestGatewayRBAC(t *testing.T) {
	ctx := t.Context()
	admin, server, probe := gatewayRBAC(t, false)
	for _, provider := range []c.Platform{c.Cloud, c.ZSvirt} {
		t.Run(string(provider), func(t *testing.T) {
			must := func(e error) {
				t.Helper()
				if e != nil {
					t.Fatal(e)
				}
			}
			f := startFixture(t, provider)
			upstream := &syntheticAPI{site: f.auth.Site}
			s := httptest.NewTLSServer(upstream)
			defer s.Close()
			p := siteFixture(t, s, f.auth.Site, nil)
			load := func(key client.ObjectKey, name string) *core.Secret {
				var sec core.Secret
				must(p.API.Get(ctx, key, &sec))
				sec.ObjectMeta = metav1.ObjectMeta{Namespace: gatewayNS, Name: name}
				must(admin.Create(ctx, &sec))
				if !apierrors.IsForbidden(probe.Get(ctx, client.ObjectKeyFromObject(&sec), &core.Secret{})) {
					t.Fatal("probe secret access")
				}
				return &sec
			}

			creds := load(p.Access.Registration.Credential, "gateway-platform-login")
			ca := load(p.Access.Registration.CA, "gateway-platform-ca")
			p.Access.Registration.Credential = client.ObjectKeyFromObject(creds)
			p.Access.Registration.CA = client.ObjectKeyFromObject(ca)
			p.Access.CredentialUID, p.Access.CredentialVersion = creds.UID, creds.ResourceVersion
			p.Access.CAUID, p.Access.CAVersion = ca.UID, ca.ResourceVersion
			checkCatalogAccess(t, admin, server, probe, f, p, creds, false)
			store := Store{API: probe, Namespace: probeNS}
			ref := Ref{Site: f.auth.Site, ID: id(24)}
			must(store.Begin(ctx, ref, f.auth.Target))
			must(store.FenceCreate(ctx, ref.Site, f.auth.Target))
			must(store.FenceCreate(ctx, ref.Site, f.auth.Target))
			if !store.CreateFenced(ctx, ref.Site, f.auth.Target) || store.Claim(ctx, ref, f.auth.Target) == nil {
				t.Fatal("late activation bypassed cancellation")
			}
			must(store.Finish(ctx, ref))
			if upstream.logins.Load() != 1 || upstream.logouts.Load() != 1 || upstream.checks.Load() != 1 || upstream.writes.Load() != 0 {
				t.Fatal("rotation or leak")
			}
			must(admin.Delete(ctx, ca))
		})
	}
}

func checkCatalogAccess(t *testing.T, admin, server, probe client.Client, f *fixture, p Platform, creds *core.Secret, reject bool) {
	t.Helper()
	ctx := t.Context()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	a := f.auth
	a.Binding.CredentialResourceVersion = creds.ResourceVersion
	a.Target = Target{RequestUID: a.Target.RequestUID, Action: ResolveCatalog}
	read := Command{Target: a.Target}
	approved := permit(a, read)
	approved.NetworkID, approved.ImageID = p.Catalog.NetworkID, p.Catalog.ImageID
	payload, e := json.Marshal([]Permit{approved})
	must(e)
	cm := &core.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: gatewayNS, Name: "gateway-permits"}, Data: map[string]string{"permits.json": string(payload)}}
	must(admin.Create(ctx, cm))
	if !apierrors.IsForbidden(probe.Update(ctx, cm)) || !apierrors.IsForbidden(server.List(ctx, &core.SecretList{}, client.InNamespace(gatewayNS))) {
		t.Fatal("overbroad permissions")
	}
	p.PolicyName, p.PolicyUID, p.API, p.CatalogOnly = cm.Name, cm.UID, server, true
	caller := p
	caller.API = probe
	dir := t.TempDir()
	must(os.Chmod(dir, 0700))
	f.startServer(t, dir, p.Resolve, p.Forward)
	store := Store{API: probe, Namespace: probeNS}
	cl, e := New(p.Site, f.service, store, caller.CallerApproval)
	must(e)
	for until := time.Now().Add(5 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		_, e = p.Resolve(ctx, a.Target)
		if e == nil || time.Now().After(until) {
			must(e)
			break
		}
	}

	result, e := cl.Execute(ctx, read)
	if reject {
		if !errors.Is(e, ErrUncertain) {
			t.Fatal("expected catalog refusal")
		}
	} else {
		must(e)
		if result.Outcome != c.Completed {
			t.Fatal("catalog")
		}
	}

	// Keep the grant and Secret UID unchanged. The version fence alone must block login.
	creds.Data["credentials"] = []byte("rotated")
	must(admin.Update(ctx, creds))
	if _, e = cl.Execute(ctx, read); e == nil {
		t.Fatal("rotation or leak")
	}
	audit, e := os.ReadFile(dir + "/events.jsonl")
	must(e)
	if strings.Count(string(audit), `"Method":"ExitReadback"`) != 1 || strings.Contains(string(audit), id(27)) {
		t.Fatal("missing, repeated or unsafe logout audit")
	}
	rows, e := store.Pending(ctx, p.Site)
	must(e)
	if len(rows) != 0 {
		t.Fatal("pending")
	}
	must(admin.Delete(ctx, creds))
	must(admin.Delete(ctx, cm))
}
