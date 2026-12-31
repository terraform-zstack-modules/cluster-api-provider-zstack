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
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
)

const uuidKey = "uuid"
const typeKey = "type"
const stateKey = "state"
const enabledState = "Enabled"
const siteNS = "site"

func command(a Authorization) Command {
	return CreateCommand(a.Target, c.CreateRequest{Operation: a.Target.Create, Name: "synthetic", NetworkID: id(20), ImageID: id(21), OfferingID: id(22), RootDiskGiB: 20, Bootstrap: c.NewBootstrap([]byte("#cloud-config\n"))})
}
func permit(a Authorization, q Command) Permit {
	return Permit{Authorization: a, PayloadSHA256: q.Digest(), NetworkID: id(20), ImageID: id(21)}
}

func (f *fixture) startServer(t *testing.T, dir string, source Authority, forward Forward) *Server {
	t.Helper()
	leaf, err := x509.ParseCertificate(f.service.Credential.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	pin := fmt.Sprintf("sha256:%x", sha256.Sum256(leaf.RawSubjectPublicKeyInfo))
	s, err := OpenServer(f.auth.Site, pin, dir, source, forward)
	if err != nil {
		t.Fatal(err)
	}
	f.server.Store(s)
	t.Cleanup(s.Close)
	return s
}

func TestConsumeOnce(t *testing.T) {
	f := startFixture(t, c.Cloud)
	cmd := command(f.auth)
	policy := permit(f.auth, cmd)
	var calls atomic.Int32
	source := func(context.Context, Target) (Permit, error) { return policy, nil }
	forward := func(context.Context, Permit, Command, func() bool) (Result, error) {
		calls.Add(1)
		return Result{Outcome: c.Completed}, nil
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	srv := f.startServer(t, dir, source, forward)
	ctx := t.Context()
	ref := Ref{Site: f.auth.Site, ID: id(31)}
	req := request{Version: protocol, Nonce: id(30), Ref: ref, Method: issue, Proposal: &proposal{Authorization: f.auth, Until: time.Now().Add(time.Second * 20)}}
	check := func(q request, ok bool) {
		t.Helper()
		if _, accepted := srv.handle(ctx, q); accepted != ok {
			t.Fatalf("wrong %s decision", q.Method)
		}
	}
	check(req, true)
	check(req, false)
	req.Method = activate
	policy.Binding.CredentialResourceVersion = "rotated"
	check(req, false)
	policy = permit(f.auth, cmd)
	check(req, false)
	req.Ref.ID = id(32)
	req.Method = issue
	check(req, true)
	req.Method = activate
	check(req, true)
	grant := req.Proposal
	req.Proposal = nil
	req.Method = execute
	bad := cmd
	bad.Bootstrap = []byte("changed")
	req.Command = &bad
	check(req, false)
	req.Command = &cmd
	check(req, false)
	req.Ref.ID = id(33)
	req.Method, req.Proposal, req.Command = issue, grant, nil
	check(req, true)
	req.Method = activate
	check(req, true)
	req.Method, req.Proposal, req.Command = execute, nil, &cmd
	check(req, true)
	check(req, false)
	srv.Close()
	srv = f.startServer(t, dir, source, forward)
	check(req, false)
	req.Method = revoke
	req.Command = nil
	check(req, true)
	req.Method = inspect
	check(req, true)
	if _, err := f.client(t).Execute(ctx, cmd); !errors.Is(err, ErrUncertain) || calls.Load() != 1 {
		t.Fatal("restart duplicated write")
	}
}

func TestQuarantine(t *testing.T) {
	f := startFixture(t, c.Cloud)
	cmd := command(f.auth)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	s := f.startServer(t, dir, func(context.Context, Target) (Permit, error) { return permit(f.auth, cmd), nil }, func(context.Context, Permit, Command, func() bool) (Result, error) { return Result{}, ErrRevocation })
	if _, err := f.client(t).Execute(t.Context(), cmd); !errors.Is(err, ErrRevocation) {
		t.Fatal("unconfirmed logout accepted")
	}
	s.Close()
	if _, err := OpenServer(s.site, s.caller, dir, s.source, s.forward); !errors.Is(err, ErrRevocation) {
		t.Fatal("lost quarantine")
	}
}

type syntheticAPI struct {
	site                            Site
	writes, logins, logouts, checks atomic.Int32
	validReply                      string
	async                           bool
	jobs                            atomic.Int32
}

func (s *syntheticAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/zstack/v1/")
	user := s.site.PrincipalUUID
	login := "accounts/users/login"
	if s.site.Scope.Platform == c.ZSvirt {
		user = ""
		login = "accounts/login"
	}
	w.Header().Set("Content-Type", "application/json")
	if path == login && r.Method == "PUT" {
		s.logins.Add(1)
		_, _ = fmt.Fprintf(w, `{"inventory":{"uuid":%q,"accountUuid":%q,"userUuid":%q}}`, id(27), s.site.AccountUUID, user)
		return
	}
	if path == "accounts/sessions/"+id(27)+"/valid" && r.Method == http.MethodGet {
		if r.Header.Get("Authorization") != "" || r.Header.Get("X-Session-Id") != "" || s.logouts.Load() != s.checks.Load()+1 {
			w.WriteHeader(403)
			return
		}
		s.checks.Add(1)
		if s.validReply != "" {
			_, _ = fmt.Fprint(w, s.validReply)
		} else {
			_, _ = fmt.Fprint(w, `{"valid":false}`)
		}
		return
	}
	if r.Header.Get("Authorization") != "OAuth "+id(27) {
		w.WriteHeader(403)
		return
	}
	row := func(v any) { _ = json.NewEncoder(w).Encode(map[string]any{"inventories": []any{v}, "total": 1}) }
	switch path {
	case "accounts/sessions/" + id(27):
		if r.Method != "DELETE" {
			w.WriteHeader(403)
			return
		}
		s.logouts.Add(1)
		w.WriteHeader(204)
	case "accounts":
		row(map[string]string{uuidKey: s.site.AccountUUID, typeKey: "Normal", stateKey: enabledState})
	case "accounts/permissions/actions", "identities/role/policy-actions":
		s.permissions(w)
	case "management-nodes/actions":
		_, _ = fmt.Fprint(w, `{"version":"1.2.3"}`)
	case "images":
		row(map[string]any{uuidKey: id(21), stateKey: enabledState, "status": "Ready", "architecture": "x86_64", "format": "qcow2", "mediaType": "RootVolumeTemplate", "size": 1024})
	case "instance-offerings":
		row(map[string]any{uuidKey: id(22), stateKey: enabledState, "cpuNum": 2, "memorySize": 2048})
	case "l3-networks/ip-ranges", "l3-networks":
		block := map[string]any{uuidKey: id(24), "l3NetworkUuid": id(20), "networkCidr": "10.1.0.0/24", "startIp": "10.1.0.2", "endIp": "10.1.0.99", "gateway": "10.1.0.1", "ipVersion": 4}
		if path != "l3-networks" {
			row(block)
			return
		}
		services := []map[string]string{}
		for _, v := range []string{"DHCP", "Userdata"} {
			services = append(services, map[string]string{"l3NetworkUuid": id(20), "networkServiceProviderUuid": id(25), "networkServiceType": v})
		}
		row(map[string]any{uuidKey: id(20), stateKey: enabledState, typeKey: "L3BasicNetwork", "category": "Private", "ipVersion": 4, "system": false, "enableIPAM": true, "ipRanges": []any{block}, "networkServices": services})
	default:
		s.compute(w, r, path)
	}
}
func (s *syntheticAPI) compute(w http.ResponseWriter, r *http.Request, path string) {
	switch path {
	case "vm-instances":
		var input struct {
			Params struct{ ResourceUUID, ImageUUID string }
		}
		if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&input) != nil || input.Params.ResourceUUID != id(6) || input.Params.ImageUUID != id(21) {
			w.WriteHeader(403)
			return
		}
		s.writes.Add(1)
		if s.async {
			w.WriteHeader(http.StatusAccepted)
			_, _ = fmt.Fprintf(w, `{"location":"https://%s/zstack/v1/api-jobs/%s"}`, r.Host, id(7))
			return
		}
		_, _ = fmt.Fprintf(w, `{"success":true,"inventory":{"uuid":%q}}`, id(6))
	case "vm-instances/" + id(6) + "/actions":
		if !s.async || r.Method != http.MethodPut {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		s.writes.Add(1)
		w.WriteHeader(http.StatusAccepted)
		_, _ = fmt.Fprintf(w, `{"location":"https://%s/zstack/v1/api-jobs/%s"}`, r.Host, id(7))
	case "api-jobs/" + id(7):
		if !s.async || r.Method != http.MethodGet || s.logouts.Load() != s.logins.Load()-1 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if s.jobs.Add(1) == 1 {
			w.WriteHeader(http.StatusAccepted)
			_, _ = fmt.Fprint(w, `{}`)
			return
		}
		_, _ = fmt.Fprintf(w, `{"success":true,"inventory":{"uuid":%q}}`, id(6))
	default:
		w.WriteHeader(403)
	}
}

func (s *syntheticAPI) permissions(w http.ResponseWriter) {
	permissions := map[string]string{}
	var rules []string
	for _, group := range registration.GatewayAPIs(s.site.Scope.Platform) {
		for _, name := range group {
			permissions[name] = "Allow"
			rules = append(rules, strings.TrimPrefix(name, "org.zstack"))
		}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"inventory": permissions, "roles": []map[string]string{{uuidKey: id(28), typeKey: "Customized"}}, "policies": rules})
}

func TestSDKGateway(t *testing.T) {
	for _, provider := range []c.Platform{c.Cloud, c.ZSvirt} {
		t.Run(string(provider), func(t *testing.T) {
			f := startFixture(t, provider)
			upstream := &syntheticAPI{site: f.auth.Site}
			server := httptest.NewTLSServer(upstream)
			defer server.Close()
			cmd := command(f.auth)
			catalog := f.auth
			catalog.Target = Target{RequestUID: f.auth.Target.RequestUID, Action: ResolveCatalog}
			read := Command{Target: catalog.Target}
			p := siteFixture(t, server, f.auth.Site, []Permit{permit(f.auth, cmd), permit(catalog, read)})
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			f.startServer(t, dir, p.Resolve, p.Forward)
			cl, err := New(f.auth.Site, f.service, f.store, func(ctx context.Context, target Target) (Authorization, error) {
				a, e := p.Resolve(ctx, target)
				return a.Authorization, e
			})
			if err != nil {
				t.Fatal(err)
			}
			for _, q := range []Command{read, read, cmd} {
				r, e := cl.Execute(t.Context(), q)
				if e != nil || r.Outcome != c.Completed {
					t.Fatalf("action=%s outcome=%d reason=%d err=%v", q.Target.Action, r.Outcome, r.Reason, e)
				}
			}
			if _, e := cl.Execute(t.Context(), cmd); e == nil || upstream.writes.Load() != 1 || upstream.logins.Load() != 3 || upstream.logouts.Load() != 3 || upstream.checks.Load() != 3 {
				t.Fatal("session leak or duplicated mutation")
			}
		})
	}
}

func siteFixture(t *testing.T, s *httptest.Server, site Site, permits []Permit) Platform {
	t.Helper()
	reg := identity.Registration{Scope: site.Scope, VersionVerified: true, Endpoint: s.URL, Tenant: "tenant",
		Credential: client.ObjectKey{Namespace: siteNS, Name: "credential"}, CA: client.ObjectKey{Namespace: siteNS, Name: "ca"}}
	data := []byte(`{"accountName":"fixture","userName":"test","password":"synthetic"}`)
	user := site.PrincipalUUID
	if site.Scope.Platform == c.ZSvirt {
		user = ""
		data = []byte(`{"accountName":"fixture","password":"synthetic"}`)
	}
	raw, err := json.Marshal(permits)
	if err != nil {
		t.Fatal(err)
	}
	policy := &core.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: siteNS, Name: "policy", UID: "pin"}, Data: map[string]string{"permits.json": string(raw)}}
	creds := &core.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: siteNS, Name: reg.Credential.Name, UID: "login", ResourceVersion: "2"}, Data: map[string][]byte{"credentials": data}}
	ca := &core.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: siteNS, Name: reg.CA.Name, UID: "roots", ResourceVersion: "3"}, Data: map[string][]byte{"ca.crt": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})}}
	return Platform{API: fake.NewClientBuilder().WithObjects(policy, creds, ca).Build(), Site: site, PolicyName: policy.Name, PolicyUID: policy.UID,
		Access:            identity.GatewayAccess{Registration: reg, CredentialUID: creds.UID, CAUID: ca.UID, CredentialVersion: "2", CAVersion: "3"},
		MaxBootstrapBytes: 128, ProtectedBindings: true,
		Catalog: cloud.CatalogQuery{Scope: site.Scope, AccountUUID: site.AccountUUID, UserUUID: user, ServerVersion: "1.2.3", NetworkID: id(20), ImageID: id(21), Architecture: "x86_64", VirtualBytes: 1024, Offerings: []string{id(22), id(22)}, Ranges: []network.Range{{NetworkID: id(20), CIDR: "10.1.0.0/24", Start: "10.1.0.2", End: "10.1.0.99", Gateway: "10.1.0.1"}}}}
}

func TestLostPlatformLogin(t *testing.T) {
	f := startFixture(t, c.Cloud)
	var attempts atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { attempts.Add(1); panic(http.ErrAbortHandler) }))
	defer server.Close()
	cmd := command(f.auth)
	read := f.auth
	read.Target = Target{RequestUID: f.auth.Target.RequestUID, Action: ResolveCatalog}
	query := Command{Target: read.Target}
	platform := siteFixture(t, server, f.auth.Site, []Permit{permit(f.auth, cmd), permit(read, query)})
	platform.CatalogOnly = true
	if _, err := platform.Resolve(t.Context(), f.auth.Target); !errors.Is(err, ErrDenied) {
		t.Fatal("probe enabled writes")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	f.startServer(t, dir, platform.Resolve, platform.Forward)
	cl, err := New(f.auth.Site, f.service, f.store, platform.CallerApproval)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = cl.Execute(t.Context(), query); !errors.Is(err, ErrRevocation) {
		t.Fatal("lost login did not quarantine")
	}
	if _, err = cl.Execute(t.Context(), query); err == nil || attempts.Load() != 1 {
		t.Fatal("reissued uncertain platform login")
	}
}

func TestPrivatePlatformCredentialPin(t *testing.T) {
	f := startFixture(t, c.ZSvirt)
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	p := siteFixture(t, server, f.auth.Site, nil)
	reg := &p.Access.Registration
	reg.Endpoint = "http://192.168.2.10:8080"
	reg.AllowInsecureHTTP = true
	reg.CA = client.ObjectKey{}
	if p.secrets(t.Context()) {
		t.Fatal("accepted stale CA binding")
	}
	p.Access.CAUID, p.Access.CAVersion = "", ""
	if !p.secrets(t.Context()) {
		t.Fatal("rejected pinned credential")
	}
	p.Access.CredentialVersion = "rotated"
	if p.secrets(t.Context()) {
		t.Fatal("accepted changed credential")
	}
}

func TestGatewayFailedExitCheck(t *testing.T) {
	for _, provider := range []c.Platform{c.Cloud, c.ZSvirt} {
		for _, reply := range []string{`{"valid":true}`, `{}`, `{"valid":null}`, `{"valid":true,"valid":false}`, `{"valid":false,"error":"unknown"}`, `not-json`} {
			f := startFixture(t, provider)
			upstream := &syntheticAPI{site: f.auth.Site, validReply: reply}
			srv := httptest.NewTLSServer(upstream)
			a := f.auth
			a.Target = Target{RequestUID: a.Target.RequestUID, Action: ResolveCatalog}
			read := Command{Target: a.Target}
			p := siteFixture(t, srv, a.Site, []Permit{permit(a, read)})
			_, err := p.Forward(t.Context(), permit(a, read), read, func() bool { return true })
			srv.Close()
			if !errors.Is(err, ErrRevocation) || upstream.checks.Load() != 1 || upstream.writes.Load() != 0 {
				t.Fatal("unknown platform logout accepted")
			}
		}
	}
}

func TestGatewayAsync(t *testing.T) {
	for _, kind := range []c.Platform{c.Cloud, c.ZSvirt} {
		t.Run(string(kind), func(t *testing.T) {
			f := startFixture(t, kind)
			upstream := &syntheticAPI{site: f.auth.Site, async: true}
			server := httptest.NewTLSServer(upstream)
			defer server.Close()
			cmd := command(f.auth)
			p := siteFixture(t, server, f.auth.Site, []Permit{permit(f.auth, cmd)})
			r, err := p.Forward(t.Context(), permit(f.auth, cmd), cmd, func() bool { return true })
			if err != nil || r.Outcome != c.Completed || r.TaskID != id(7) || upstream.jobs.Load() != 2 || upstream.writes.Load() != 1 || upstream.checks.Load() != 1 {
				t.Fatalf("async outcome=%d reason=%d jobs=%d", r.Outcome, r.Reason, upstream.jobs.Load())
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			accepted := c.NewReceipt(c.Accepted, id(7), c.NoFailure)
			r, err = settle(ctx, nil, cmd.Target.Create, accepted, func() bool { return true })
			if err != nil || r.Outcome != c.Accepted || r.TaskID != id(7) {
				t.Fatal("lost task on timeout")
			}
		})
	}
}

func TestGatewayAsyncPower(t *testing.T) {
	for _, kind := range []c.Platform{c.Cloud, c.ZSvirt} {
		for _, start := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/start=%t", kind, start), func(t *testing.T) {
				f := startFixture(t, kind)
				upstream := &syntheticAPI{site: f.auth.Site, async: true}
				server := httptest.NewTLSServer(upstream)
				defer server.Close()
				p := siteFixture(t, server, f.auth.Site, nil)
				current := func() bool { return true }
				ctx := t.Context()
				err := p.Access.WithOperation(ctx, p.API, p.open(f.auth.Target, current), p.Catalog.NetworkID, func(api c.Compute) error {
					b := f.auth.Target.Create.Binding
					got := api.(backend).GatewayPower(ctx, b, start, id(7))
					r, e := settle(ctx, api, c.Operation{Binding: b, ID: id(7)}, got, current)
					if e != nil || r.Outcome != c.Completed || r.TaskID != id(7) {
						t.Errorf("power outcome=%d reason=%d", r.Outcome, r.Reason)
					}
					return e
				})
				if err != nil || upstream.writes.Load() != 1 || upstream.checks.Load() != 1 || upstream.jobs.Load() != 2 {
					t.Fatalf("power writes=%d checks=%d jobs=%d", upstream.writes.Load(), upstream.checks.Load(), upstream.jobs.Load())
				}
			})
		}
	}
}

type recycleProbe struct {
	c.Compute
	c.Retirer
	target c.RecycleTarget
}

func (p recycleProbe) InspectRetirement(context.Context, c.Binding) (c.RecycleTarget, c.Reason) {
	return p.target, c.NoFailure
}

func TestRetirementReadback(t *testing.T) {
	for _, kind := range []c.Platform{c.Cloud, c.ZSvirt} {
		t.Run(string(kind), func(t *testing.T) {
			a := startFixture(t, kind).auth
			a.Target.Action, a.Target.ReadOf = ReadOriginal, RetireVM
			a.Target.OperationID, a.Target.RootUUID = "retire-"+a.Target.Create.ID, id(42)
			cmd := Command{Target: a.Target}
			if !cmd.valid(a.Site) {
				t.Fatal("invalid read scope")
			}
			p := permit(a, cmd)
			v := c.RecycleTarget{Binding: a.Target.Create.Binding, State: c.InRecycleBin, RootVolumeUUID: a.Target.RootUUID, ImageID: p.ImageID}
			check := func(target c.RecycleTarget, live func() bool) (Result, error) {
				return perform(t.Context(), recycleProbe{target: target}, p, cmd, live)
			}
			current := func() bool { return true }
			r, err := check(v, current)
			if err != nil || r.Recycle == nil || *r.Recycle != v {
				t.Fatal("original target lost")
			}
			job := a.Target
			job.TaskID = id(41)
			if r.recycleMatches(job) || (Result{Outcome: c.Completed}).recycleMatches(a.Target) {
				t.Fatal("confused task completion and retirement evidence")
			}
			mixed := r
			mixed.Instance = &c.Instance{Binding: v.Binding}
			if mixed.recycleMatches(a.Target) {
				t.Fatal("mixed VM and disk responses")
			}
			mixed = r
			mixed.TaskID = job.TaskID
			if mixed.recycleMatches(a.Target) {
				t.Fatal("mixed task and disk responses")
			}
			for _, edit := range []func(*c.RecycleTarget){
				func(x *c.RecycleTarget) { x.RootVolumeUUID = id(43) },
				func(x *c.RecycleTarget) { x.ImageID = id(44) },
				func(x *c.RecycleTarget) { x.Binding.MachineUID = "foreign" },
				func(x *c.RecycleTarget) { x.State = c.ConfirmedRemoved },
			} {
				other := v
				edit(&other)
				if _, err = check(other, current); err == nil {
					t.Fatal("unverified target returned")
				}
			}
			calls := 0
			if _, err = check(v, func() bool { calls++; return calls == 1 }); err == nil {
				t.Fatal("published after revocation")
			}
		})
	}
}

func TestLoanAcrossRefresh(t *testing.T) {
	for _, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
		t.Run(string(platform), func(t *testing.T) {
			f := startFixture(t, platform)
			f.auth.ValidUntil = time.Now().UTC().Add(25 * time.Second)
			cmd := command(f.auth)
			original := permit(f.auth, cmd)
			var issued atomic.Bool
			var calls atomic.Int32
			source := func(context.Context, Target) (Permit, error) {
				p := original
				if issued.Swap(true) {
					p.ValidUntil = p.ValidUntil.Add(time.Minute)
				}
				return p, nil
			}
			forward := func(ctx context.Context, p Permit, _ Command, current func() bool) (Result, error) {
				calls.Add(1)
				if deadline, ok := ctx.Deadline(); !ok || deadline.After(original.ValidUntil) || p != original || !current() {
					return Result{}, ErrDenied
				}
				return Result{Outcome: c.Completed}, nil
			}
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			f.startServer(t, dir, source, forward)
			client := f.client(t)
			client.resolve = func(context.Context, Target) (Authorization, error) {
				a := original.Authorization
				if issued.Load() {
					a.ValidUntil = a.ValidUntil.Add(time.Minute)
				}
				return a, nil
			}
			result, err := client.Execute(t.Context(), cmd)
			if err != nil || result.Outcome != c.Completed || calls.Load() != 1 {
				t.Fatalf("renewal lost the original loan: %v, calls=%d", err, calls.Load())
			}
		})
	}
}

func TestRenewalLimits(t *testing.T) {
	f := startFixture(t, c.Cloud)
	original := f.auth
	for _, change := range []func(*Authorization){
		func(a *Authorization) { a.ValidUntil = original.ValidUntil.Add(-time.Second) },
		func(a *Authorization) { a.LogValidUntil = a.LogValidUntil.Add(time.Second) },
		func(a *Authorization) { a.Binding.PolicyGeneration++ },
		func(a *Authorization) { a.ApprovalID = id(101) },
		func(a *Authorization) { a.Capabilities = c.Denied },
		func(a *Authorization) { a.Target.Create.ID = id(102) },
	} {
		next := original
		next.ValidUntil = next.ValidUntil.Add(time.Minute)
		change(&next)
		if next.covers(original) {
			t.Fatal("changed authorization accepted as renewal")
		}
	}
	cl := f.client(t)
	expired := original
	expired.ValidUntil = time.Now().Add(-time.Second)
	if cl.current(t.Context(), expired) {
		t.Fatal("revived expired loan")
	}
}
