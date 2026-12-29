//go:build livegateway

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
	"io"
	"os"
	"strings"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	strict "sigs.k8s.io/json"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
)

type liveInput struct {
	ExpectCatalogRejected bool
	Endpoint              string
	AllowInsecureHTTP     bool
	Catalog               cloud.CatalogQuery
	Credentials           struct {
		AccountName string `json:"accountName"`
		UserName    string `json:"userName,omitempty"`
		Password    string `json:"password"`
	}
}

// TestLiveGatewayCatalog runs real platform reads only, with disposable local
// management state. The caller must supply a dedicated read-only identity.
func TestLiveGatewayCatalog(t *testing.T) {
	if os.Getenv("CAPZ_LIVE_GATEWAY_READ") != "1" {
		t.Skip("explicit opt-in required")
	}
	const limit = 64 << 10
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, limit+1))
	defer clear(raw)
	var in liveInput
	if err != nil || len(raw) > limit {
		t.Fatal("invalid input")
	}
	if bad, e := strict.UnmarshalStrict(raw, &in); e != nil || len(bad) != 0 || !in.AllowInsecureHTTP || !identity.PrivateHTTPOrigin(in.Endpoint) {
		t.Fatal("invalid private HTTP registration")
	}
	q := in.Catalog
	login := in.Credentials
	if login.Password == "" || login.AccountName == "" || strings.EqualFold(login.AccountName, "admin") || (q.Scope.Platform == c.Cloud) != (login.UserName != "") {
		t.Fatal("expected dedicated read-only credentials")
	}
	f := startFixture(t, q.Scope.Platform)
	site := f.auth.Site
	site.Scope, site.AccountUUID, site.PrincipalUUID = q.Scope, q.AccountUUID, q.UserUUID
	if q.Scope.Platform == c.ZSvirt && q.UserUUID == "" {
		site.PrincipalUUID = q.AccountUUID
	}
	if !site.valid() {
		t.Fatal("invalid site")
	}
	f.auth.Site = site
	f.auth.Binding.ConnectionID = q.Scope.ConnectionID
	f.auth.LogDigest = ""
	f.auth.LogValidUntil = time.Time{}
	admin, server, probe := gatewayRBAC(t, true)
	data, err := json.Marshal(login)
	if err != nil {
		t.Fatal("invalid login")
	}
	defer clear(data)
	creds := &core.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: gatewayNS, Name: "gateway-platform-login"}, Data: map[string][]byte{"credentials": data}}
	ctx := t.Context()
	if admin.Create(ctx, creds) != nil {
		t.Fatal("could not install site login")
	}
	if !apierrors.IsForbidden(probe.Get(ctx, client.ObjectKeyFromObject(creds), &core.Secret{})) || !apierrors.IsForbidden(server.Get(ctx, client.ObjectKey{Namespace: gatewayNS, Name: "gateway-platform-ca"}, &core.Secret{})) {
		t.Fatal("unexpected secret permission")
	}
	reg := identity.Registration{Scope: q.Scope, Tenant: q.Scope.Namespace, Credential: client.ObjectKeyFromObject(creds), Endpoint: in.Endpoint, AllowInsecureHTTP: true, VersionVerified: true}
	p := Platform{Site: site, CatalogOnly: true, Catalog: q, Access: identity.GatewayAccess{Registration: reg, CredentialUID: creds.UID, CredentialVersion: creds.ResourceVersion}}
	checkCatalogAccess(t, admin, server, probe, f, p, creds, in.ExpectCatalogRejected)
}
