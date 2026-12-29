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

package nodeverify

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/zstack"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/zsvirt"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

type secretSource struct {
	client.Reader
	ca       []byte
	platform c.Platform
}

func (s secretSource) Get(_ context.Context, k client.ObjectKey, o client.Object, _ ...client.GetOption) error {
	v := o.(*core.Secret)
	v.ObjectMeta = meta.ObjectMeta{Name: k.Name, Namespace: k.Namespace, UID: types.UID(k.Name), ResourceVersion: "1"}
	switch {
	case k.Name == "ca":
		v.Data = map[string][]byte{"ca.crt": s.ca}
	case s.platform == c.Cloud:
		v.Data = map[string][]byte{"credentials": []byte(`{"accountName":"demo","userName":"sub","password":"synthetic"}`)}
	default:
		v.Data = map[string][]byte{"credentials": []byte(`{"accountName":"demo","password":"synthetic"}`)}
	}
	return nil
}

type sdkFixture struct {
	grant             Grant
	permissions       map[string]string
	logouts, tagReads atomic.Int32
	wrong             atomic.Bool
}

func (f *sdkFixture) serve(t *testing.T, w http.ResponseWriter, r *http.Request) {
	s := f.grant.Target.Subject
	d := s.Delivery
	b := d.Create.Binding
	session := strings.Repeat("a", 32)
	user := strings.Repeat("b", 32)
	if r.TLS == nil || !strings.HasPrefix(r.URL.Path, "/zstack/v1/") {
		t.Error("untrusted endpoint")
		return
	}
	path := r.Method + " " + strings.TrimPrefix(r.URL.Path, "/zstack/v1/")
	if path == "PUT accounts/users/login" && b.Scope.Platform == c.Cloud {
		_, _ = fmt.Fprintf(w, `{"inventory":{"uuid":%q,"accountUuid":%q,"userUuid":%q}}`, session, s.Account, user)
		return
	}
	if path == "PUT accounts/login" && b.Scope.Platform == c.ZSvirt {
		_, _ = fmt.Fprintf(w, `{"inventory":{"uuid":%q,"accountUuid":%q}}`, session, s.Account)
		return
	}
	if r.Header.Get("Authorization") != "OAuth "+session {
		t.Error("unauthenticated")
		return
	}
	switch path {
	case "PUT accounts/permissions/actions":
		_ = json.NewEncoder(w).Encode(map[string]any{"inventory": f.permissions})
	case "GET accounts":
		_, _ = fmt.Fprintf(w, `{"inventories":[{"uuid":%q,"type":"Normal","state":"Enabled"}],"total":1}`, s.Account)
	case "GET identities/role/policy-actions":
		_, _ = fmt.Fprintf(w, `{"roles":[{"uuid":%q,"type":"Customized"}],"policies":[".header.vm.**",".header.tag.*",".header.identity.**",".header.image.APIQueryImageMsg",".header.configuration.APIQueryInstanceOfferingMsg",".header.network.l3.APIQueryL3NetworkMsg"]}`, user)
	case "GET l3-networks":
		_, _ = fmt.Fprintf(w, `{"inventories":[{"uuid":%q,"state":"Enabled","system":false,"networkServices":[{"l3NetworkUuid":%q,"networkServiceProviderUuid":"provider","networkServiceType":"DHCP"},{"l3NetworkUuid":%q,"networkServiceProviderUuid":"provider","networkServiceType":"Userdata"}]}]}`, d.NetworkID, d.NetworkID, d.NetworkID)
	case "GET vm-instances":
		_, _ = fmt.Fprintf(w, `{"inventories":[{"uuid":%q,"imageUuid":%q,"state":"Running","vmNics":[{"vmInstanceUuid":%q,"l3NetworkUuid":%q,"ip":"192.0.2.10"}]}],"total":1}`, b.VMUUID, d.ImageID, b.VMUUID, d.NetworkID)
	case "GET accounts/resources/refs":
		account := s.Account
		if f.wrong.Load() {
			account = user
		}
		_, _ = fmt.Fprintf(w, `{"inventories":[{"resourceUuid":%q,"resourceType":"VmInstanceVO","accountUuid":%q}],"total":1}`, b.VMUUID, account)
	case "GET user-tags":
		_, _ = fmt.Fprintf(w, `{"inventories":[{"resourceUuid":%q,"resourceType":"VmInstanceVO","tag":%q}],"total":1}`, b.VMUUID, "capz-owner::"+b.ClusterUID+"::"+b.MachineUID)
	case "GET system-tags":
		f.tagReads.Add(1)
		_, _ = fmt.Fprintf(w, `{"inventories":[{"resourceUuid":%q,"resourceType":"VmInstanceVO","type":"System","uuid":%q,"tag":"userdata::fixture","inherent":false}],"total":1}`, b.VMUUID, s.TagUUID)
	case "DELETE accounts/sessions/" + session:
		f.logouts.Add(1)
		w.WriteHeader(http.StatusNoContent)
	default:
		t.Errorf("unexpected action %s", path)
		w.WriteHeader(http.StatusForbidden)
	}
}

func TestSDKObservation(t *testing.T) {
	for _, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
		t.Run(string(platform), func(t *testing.T) {
			g := setup(t, platform, "absent", nil).grant
			f := sdkFixture{grant: g, permissions: map[string]string{}}
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { f.serve(t, w, r) }))
			t.Cleanup(srv.Close)
			s := g.Target.Subject
			scope := g.Operation.Binding.Scope
			apis := map[c.Permission][]string{}
			for _, p := range []c.Permission{c.ScopeRead, c.CatalogUse, c.BootstrapDeliver, c.VMCreate, c.OperationRead, c.VMRetire} {
				name := "synthetic." + string(p)
				apis[p] = []string{name}
				f.permissions[name] = "Allow"
			}
			open := zstack.NewOpen(func(context.Context, c.Scope, string, string) zstack.Profile {
				return zstack.Profile{Scope: scope, AccountUUID: s.Account, NetworkID: s.Delivery.NetworkID, ProtectedBindings: true, MaxBootstrapBytes: 64, APIs: apis}
			})
			if platform == c.ZSvirt {
				open = zsvirt.NewAccountOpen(func(context.Context, c.Scope, string, string) zsvirt.Profile {
					return zsvirt.Profile{Scope: scope, AccountUUID: s.Account, NetworkID: s.Delivery.NetworkID, ProtectedBindings: true, MaxBootstrapBytes: 64, APIs: zsvirt.AccountAPIs()}
				})
			}
			ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
			pool, err := identity.NewPool(secretSource{ca: ca, platform: platform}, func(context.Context, identity.Request) (identity.Registration, error) {
				return identity.Registration{Scope: scope, Tenant: testTenant, VersionVerified: true, Endpoint: srv.URL, Credential: client.ObjectKey{Namespace: scope.Namespace, Name: g.ConnectionSecret}, CA: client.ObjectKey{Namespace: scope.Namespace, Name: "ca"}}, nil
			}, open, 5*time.Second)
			must(t, err)
			defer func() {
				must(t, pool.Close(t.Context()))
				if f.logouts.Load() != 1 {
					t.Error("session not closed")
				}
			}()
			p := livePlatform{pool}
			instance, err := p.lookup(t.Context(), g)
			must(t, err)
			if instance.Binding != g.Operation.Binding || !instance.Running || !instance.Protected || len(instance.Addresses) != 1 {
				t.Fatal("invalid instance")
			}
			o := Observation{Guest: vm.CopyUnreadable, Outcome: wire.Consumed}
			state, err := p.inspect(t.Context(), g, o)
			must(t, err)
			if state != vm.CopyReadable || f.tagReads.Load() != 2 {
				t.Fatal("original copies")
			}
			f.wrong.Store(true)
			if _, err = p.lookup(t.Context(), g); err == nil {
				t.Fatal("other tenant")
			}
			if state, err = p.inspect(t.Context(), g, o); err == nil || state != vm.CopyUnknown || f.tagReads.Load() != 2 {
				t.Fatal("foreign tag read")
			}
		})
	}
}
