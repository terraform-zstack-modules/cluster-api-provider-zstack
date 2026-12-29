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

package zsvirt

import (
	"context"
	"crypto/sha512"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
)

const (
	accountID = "11111111111111111111111111111111"
	userID    = "22222222222222222222222222222222"
	sessionID = "33333333333333333333333333333333"
	networkID = "44444444444444444444444444444444"
	imageID   = "55555555555555555555555555555555"
	machineID = "66666666666666666666666666666666"
	otherID   = "77777777777777777777777777777777"
	taskID    = "88888888888888888888888888888888"
	api       = "/zstack/v1/"
)

type secrets struct {
	client.Reader
	ca      []byte
	account bool
}

func (r secrets) Get(_ context.Context, k client.ObjectKey, obj client.Object, _ ...client.GetOption) error {
	secret := obj.(*corev1.Secret)
	secret.ObjectMeta = metav1.ObjectMeta{Name: k.Name, Namespace: k.Namespace, UID: types.UID(k.Name), ResourceVersion: "1"}
	if k.Name == "ca" {
		secret.Data = map[string][]byte{"ca.crt": r.ca}
	} else if r.account {
		secret.Data = map[string][]byte{"credentials": []byte(accountSecret)}
	} else {
		secret.Data = map[string][]byte{"credentials": []byte(`{"accountName":"demo","userName":"sub","password":"synthetic"}`)}
	}
	return nil
}

type fixture struct {
	wrongHost, redirectLogin, logoutObject bool
	profile                                Profile
	account                                *accountFixture
	permission                             map[string]string
	network                                string
	extra                                  http.HandlerFunc
	logins, logouts, writes                atomic.Int32
}

func newFixture() *fixture {
	scope := c.Scope{Platform: c.ZSvirt, Namespace: "tenant", ConnectionID: "connection", Project: "project"}
	f := &fixture{
		profile: Profile{Scope: scope, AccountUUID: accountID, NetworkID: networkID,
			APIs: map[c.Permission][]string{}, MaxBootstrapBytes: 64, ProtectedBindings: true},
		permission: map[string]string{},
		network: fmt.Sprintf(`{"inventories":[{"uuid":%q,"state":"Enabled","system":false,"createDate":"Jan 2, 2025 3:04:05 PM","networkServices":[
   {"l3NetworkUuid":%q,"networkServiceProviderUuid":"provider","networkServiceType":"DHCP"},
   {"l3NetworkUuid":%q,"networkServiceProviderUuid":"provider","networkServiceType":"Userdata"}]}]}`, networkID, networkID, networkID),
	}
	for _, grant := range grants {
		name := "synthetic." + string(grant)
		f.profile.APIs[grant] = []string{name}
		f.permission[name] = "Allow"
	}
	return f
}

func (f *fixture) subUserLogin(t *testing.T, w http.ResponseWriter, r *http.Request) {
	if f.redirectLogin {
		http.Redirect(w, r, "https://other.invalid/private", http.StatusFound)
		return
	}
	var body map[string]map[string]string
	if json.NewDecoder(r.Body).Decode(&body) != nil {
		t.Error("invalid login payload")
	}
	fields := body["logInByUser"]
	if len(body) != 1 || len(fields) != 3 || fields["accountName"] != "demo" || fields["userName"] != "sub" ||
		fields["password"] != fmt.Sprintf("%x", sha512.Sum512([]byte("synthetic"))) || r.Header.Get("Authorization") != "" {
		t.Error("expected only account name, user name and password digest")
	}
	_, _ = fmt.Fprintf(w, `{"inventory":{"uuid":%q,"accountUuid":%q,"userUuid":%q,"createDate":"Jan 2, 2025 3:04:05 PM","expiredDate":"2025-01-02T10:00:00Z"}}`, sessionID, accountID, userID)
}

func (f *fixture) serve(t *testing.T, w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil {
		t.Error("cleartext request")
	}
	if f.account != nil && r.Method == http.MethodPut {
		f.logins.Add(1)
		f.account.login(t, w, r)
		return
	}
	if r.Method == http.MethodPut && r.URL.Path == api+"accounts/users/login" {
		f.logins.Add(1)
		f.subUserLogin(t, w, r)
		return
	}
	if r.Header.Get("Authorization") != "OAuth "+sessionID || r.Header.Get("X-Session-Id") != sessionID {
		t.Error("missing SDK session headers")
	}
	switch r.Method + " " + r.URL.Path {
	case "PUT " + api + "accounts/permissions/actions":
		var body struct {
			CheckApiPermission struct {
				UserUuid *string
				ApiNames []string
			}
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil || body.CheckApiPermission.UserUuid == nil || *body.CheckApiPermission.UserUuid != userID ||
			len(body.CheckApiPermission.ApiNames) != len(grants) {
			t.Error("incorrect permission scope")
		}
		if err := json.NewEncoder(w).Encode(map[string]any{"inventory": f.permission}); err != nil {
			t.Error("cannot send response")
		}
	case "GET " + api + "accounts":
		if f.account == nil || r.URL.Query().Get("q") != "uuid="+accountID {
			t.Error("wrong account query")
			return
		}
		_, _ = fmt.Fprint(w, f.account.self)
	case "GET " + api + "identities/role/policy-actions":
		if f.account == nil || r.URL.RawQuery != "" {
			t.Error("wrong policy source")
			return
		}
		if err := json.NewEncoder(w).Encode(f.account.policy); err != nil {
			t.Error(err)
		}
	case "GET " + api + "l3-networks":
		if r.URL.Query().Get("q") != "uuid="+networkID {
			t.Error("wrong network query")
		}
		_, _ = fmt.Fprint(w, f.network)
	case "DELETE " + api + "accounts/sessions/" + sessionID:
		f.logouts.Add(1)
		if f.logoutObject {
			_, _ = fmt.Fprint(w, `{}`)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		if r.Method == http.MethodPost {
			f.writes.Add(1)
		}
		if f.extra == nil {
			t.Error("unexpected backend request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.extra(w, r)
	}
}

func (f *fixture) connect(t *testing.T) (*identity.Pool, identity.Request) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { f.serve(t, w, r) }))
	t.Cleanup(srv.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	scope := f.profile.Scope
	credential := types.NamespacedName{Namespace: scope.Namespace, Name: "login"}
	reg := identity.Registration{Scope: scope, Tenant: "tenant", VersionVerified: true, Endpoint: srv.URL, Credential: credential,
		CA: types.NamespacedName{Namespace: scope.Namespace, Name: "ca"}}
	if f.wrongHost {
		reg.Endpoint = strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	}
	resolve := func(_ context.Context, actual c.Scope, account, network string) Profile {
		if actual != scope || account != accountID || network != networkID {
			return Profile{}
		}
		return f.profile
	}
	open := NewOpen(resolve)
	if f.account != nil {
		open = NewAccountLifecycleOpen(resolve, Retirement{})
	}
	pool, err := identity.NewPool(secrets{ca: ca, account: f.account != nil}, func(context.Context, identity.Request) (identity.Registration, error) { return reg, nil }, open, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := pool.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	return pool, identity.Request{Namespace: scope.Namespace, Platform: scope.Platform, Project: scope.Project, NetworkID: networkID,
		ConnectionSecret: credential, Bound: &scope}
}

func (f *fixture) run(t *testing.T, fn func(context.Context, c.Compute)) {
	t.Helper()
	pool, req := f.connect(t)
	if err := pool.WithSession(t.Context(), req, fn); err != nil {
		t.Fatal(err)
	}
}

func TestProjectPreflight(t *testing.T) {
	f := newFixture()
	f.run(t, func(ctx context.Context, s c.Compute) {
		scope := f.profile.Scope
		caps, reason := s.Capabilities(ctx, scope, networkID)
		if reason != c.NoFailure || caps.TaskQuery != c.Allowed || caps.Scope != scope || caps.Network != c.Allowed || caps.BootstrapDelivery != c.Allowed {
			t.Fatal("incomplete project capabilities")
		}
		scope.Project = "foreign"
		if _, reason = s.Capabilities(ctx, scope, networkID); reason != c.ScopeMismatch {
			t.Error("accepted foreign project")
		}
		if s.CreateVM(ctx, f.request()).Outcome() != c.Rejected {
			t.Error("failed preflight retained an earlier authorization")
		}
	})
	if f.writes.Load() != 0 || f.logins.Load() != 1 {
		t.Fatal("unexpected preflight side effects")
	}
}

func TestUnknownOrDeniedBlocksDispatch(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*fixture)
		want   error
	}{
		{"project", func(f *fixture) { f.profile.AccountUUID = otherID }, identity.ErrProjectMismatch},
		{"protection", func(f *fixture) { f.profile.ProtectedBindings = false }, identity.ErrPermissionUnknown},
		{"unmapped", func(f *fixture) { delete(f.profile.APIs, c.ScopeRead) }, identity.ErrPermissionUnknown},
		{"network", func(f *fixture) { f.network = `{"inventories":[]}` }, identity.ErrProjectMismatch},
		{"disabled", func(f *fixture) { f.network = strings.Replace(f.network, "Enabled", "Disabled", 1) }, identity.ErrNetworkUnsupported},
		{"system network", func(f *fixture) { f.network = strings.Replace(f.network, `"system":false`, `"system":true`, 1) }, identity.ErrNetworkUnsupported},
		{"missing system", func(f *fixture) { f.network = strings.Replace(f.network, `"system":false,`, "", 1) }, identity.ErrNetworkUnsupported},
		{"null system", func(f *fixture) { f.network = strings.Replace(f.network, `"system":false`, `"system":null`, 1) }, identity.ErrNetworkUnsupported},
		{"missing userdata", func(f *fixture) { f.network = strings.Replace(f.network, "Userdata", "DNS", 1) }, identity.ErrBootstrapBlocked},
		{"bootstrap", func(f *fixture) { f.profile.MaxBootstrapBytes = 0 }, identity.ErrBootstrapBlocked},
		{"denied", func(f *fixture) { f.permission["synthetic.vm.retire"] = "Deny" }, identity.ErrPermissionDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture()
			tc.mutate(f)
			f.assertBlocked(t, tc.want)
		})
	}
	for _, grant := range grants {
		t.Run(string(grant), func(t *testing.T) {
			f := newFixture()
			delete(f.permission, f.profile.APIs[grant][0])
			f.assertBlocked(t, identity.ErrPermissionUnknown)
		})
	}
}

func (f *fixture) assertBlocked(t *testing.T, want error) {
	t.Helper()
	pool, req := f.connect(t)
	err := pool.WithSession(t.Context(), req, func(context.Context, c.Compute) { t.Error("unsafe dispatch") })
	if err != want || f.logouts.Load() != 1 || f.writes.Load() != 0 {
		t.Fatalf("preflight failure: %v, expected %v", err, want)
	}
}

func TestLoginTrustBoundary(t *testing.T) {
	for _, tc := range []struct {
		name     string
		expected error
		logins   int32
	}{
		{"hostname", identity.ErrTLSUntrusted, 0},
		{"redirect", identity.ErrTargetDenied, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture()
			f.wrongHost = tc.name == "hostname"
			f.redirectLogin = tc.name == "redirect"
			pool, req := f.connect(t)
			err := pool.WithSession(t.Context(), req, func(context.Context, c.Compute) { t.Fatal("unsafe dispatch") })
			if err != tc.expected || f.logins.Load() != tc.logins || f.writes.Load() != 0 {
				t.Fatalf("expected %v and %d login calls; got matching error=%t and %d calls", tc.expected, tc.logins, err == tc.expected, f.logins.Load())
			}
		})
	}
}

func TestLogoutEmptyObject(t *testing.T) {
	f := newFixture()
	f.logoutObject = true
	f.profile.ProtectedBindings = false
	f.assertBlocked(t, identity.ErrPermissionUnknown)
}

const accountSecret = `{"accountName":"demo","password":"synthetic"}`

type accountFixture struct {
	self   string
	policy accountPolicies
}

func newAccountFixture() *fixture {
	f := newFixture()
	f.profile.APIs = AccountAPIs()
	f.account = &accountFixture{
		self: fmt.Sprintf(`{"inventories":[{"uuid":%q,"type":"Normal","state":"Enabled"}],"total":1}`, accountID),
		policy: accountPolicies{
			Roles:    []struct{ UUID, Type string }{{otherID, "Predefined"}, {userID, "Customized"}},
			Policies: []string{".header.vm.**", ".header.tag.*", ".header.identity.**", ".header.image.APIQueryImageMsg", ".header.configuration.APIQueryInstanceOfferingMsg", ".header.network.l3.APIQueryL3NetworkMsg"},
		},
	}
	return f
}

func (*accountFixture) login(t *testing.T, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	var body map[string]map[string]string
	if r.URL.Path != api+"accounts/login" || json.NewDecoder(r.Body).Decode(&body) != nil {
		t.Error("wrong account login")
		return
	}
	fields := body["logInByAccount"]
	if len(body) != 1 || len(fields) != 2 || fields["accountName"] != "demo" || fields["password"] != fmt.Sprintf("%x", sha512.Sum512([]byte("synthetic"))) || r.Header.Get("Authorization") != "" {
		t.Error("unexpected account credentials")
	}
	_, _ = fmt.Fprintf(w, `{"inventory":{"uuid":%q,"accountUuid":%q}}`, sessionID, accountID)
}

func TestExplicitAccountLogin(t *testing.T) {
	for _, raw := range []string{
		`{"accountName":"demo","password":"synthetic","userName":""}`,
		`{"accountName":"demo","password":"synthetic","userName":"sub"}`,
		`{"accountName":"demo","password":"synthetic","password":"other"}`,
		`{"accountName":"demo","password":""}`,
	} {
		if _, body := loginRequest([]byte(raw), true); body != nil {
			t.Fatal("accepted ambiguous account credentials")
		}
	}
	if _, body := loginRequest([]byte(accountSecret), false); body != nil {
		t.Fatal("fell back from sub-user mode")
	}
}

func TestAccountRecheck(t *testing.T) {
	f := newAccountFixture()
	request := f.request()
	f.extra = func(w http.ResponseWriter, r *http.Request) {
		checkCreate(t, r, request)
		_, _ = fmt.Fprintf(w, `{"inventory":{"uuid":%q}}`, machineID)
	}
	pool, req := f.connect(t)
	err := pool.WithSession(t.Context(), req, func(ctx context.Context, s c.Compute) {
		if s.CreateVM(ctx, request).Outcome() != c.Completed {
			t.Fatal("account create failed")
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	f.account.policy.Policies[0] = ".header.vm.APICreateVmInstanceMsg"
	err = pool.WithSession(t.Context(), req, func(context.Context, c.Compute) { t.Error("used stale authorization") })
	if err != identity.ErrPermissionDenied || f.logins.Load() != 1 || f.logouts.Load() != 1 || f.writes.Load() != 1 {
		t.Fatalf("unexpected recheck: %v", err)
	}
}

func TestAccountRejectUnproven(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*fixture)
		want   error
	}{
		{"foreign account", func(f *fixture) { f.account.self = strings.Replace(f.account.self, accountID, otherID, 1) }, identity.ErrProjectMismatch},
		{"admin", func(f *fixture) { f.account.self = strings.Replace(f.account.self, "Normal", "SystemAdmin", 1) }, identity.ErrPermissionDenied},
		{"disabled", func(f *fixture) { f.account.self = strings.Replace(f.account.self, "Enabled", "Disabled", 1) }, identity.ErrPermissionDenied},
		{"no roles", func(f *fixture) { f.account.policy.Roles = nil }, identity.ErrPermissionUnknown},
		{"no policies", func(f *fixture) { f.account.policy.Policies = nil }, identity.ErrPermissionUnknown},
		{"bad role", func(f *fixture) { f.account.policy.Roles[0].Type = "Unknown" }, identity.ErrPermissionUnknown},
		{"missing required", func(f *fixture) { f.profile.APIs[c.OperationRead] = f.profile.APIs[c.OperationRead][:1] }, identity.ErrPermissionUnknown},
		{"wildcard request", func(f *fixture) {
			f.profile.APIs[c.ScopeRead] = append(f.profile.APIs[c.ScopeRead], "org.zstack.header.vm.*")
		}, identity.ErrPermissionUnknown},
		{"exclude", func(f *fixture) {
			f.account.policy.Policies = append(f.account.policy.Policies, "Exclude: .header.vm.APICreateVmInstanceMsg")
		}, identity.ErrPermissionUnknown},
		{"conditional", func(f *fixture) { f.account.policy.Policies[0] = ".header.vm.** -> " + machineID }, identity.ErrPermissionUnknown},
		{"global", func(f *fixture) { f.account.policy.Policies[0] = ".header.**" }, identity.ErrPermissionUnknown},
		{"package boundary", func(f *fixture) { f.account.policy.Policies[0] = ".header.v.**" }, identity.ErrPermissionDenied},
		{"nonrecursive", func(f *fixture) { f.account.policy.Policies[2] = ".header.identity.*" }, identity.ErrPermissionDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAccountFixture()
			tc.change(f)
			f.assertBlocked(t, tc.want)
		})
	}
}
