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
	"fmt"
	"net/http"
	"strings"
	"testing"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/internal/frontend"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
)

const (
	endpointBasic = "L3BasicNetwork"
	nextUID       = "machine-two"
	poolJSON      = `{"uuid":"` + imageID + `","l3NetworkUuid":"` + networkID + `","ipVersion":4,"prefixLen":24,"netmask":"255.255.255.0","networkCidr":"192.0.2.0/24","startIp":"192.0.2.100","endIp":"192.0.2.199","gateway":"192.0.2.1"}`
	oldIP         = "192.0.2.101"
	newIP         = "192.0.2.102"
)

type endpointFixture struct {
	*fixture
	key                                     network.Key
	pool, accountOwner, nicState, tagSuffix string
	oldState, newState                      string
}

func newEndpointFixture(t *testing.T) *endpointFixture {
	t.Helper()
	f := newAccountFixture()
	f.profile.APIs[c.CatalogUse] = append(f.profile.APIs[c.CatalogUse], rangeQueryAPI)
	f.account.policy.Policies = append(f.account.policy.Policies, ".header.network.l3.APIQueryIpRangeMsg")
	f.network = strings.ReplaceAll(f.network, `"provider"`, `"`+otherID+`"`)
	f.network = strings.Replace(f.network, `"networkServices"`, `"type":"L3BasicNetwork","category":"Private","ipVersion":4,"enableIPAM":true,"ipRanges":[`+poolJSON+`],"networkServices"`, 1)
	e := &endpointFixture{fixture: f, key: network.Key{Scope: f.profile.Scope, ClusterUID: "cluster", NetworkID: networkID},
		pool: poolJSON, accountOwner: accountID, nicState: "enable", oldState: memberRunning, newState: memberRunning}
	f.extra = func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Query().Get("replyWithCount") != "true" {
			t.Error("expected a counted inventory read")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		row := e.row(r.URL.Path, r.URL.Query().Get("q"))
		if row == "" {
			t.Error("unscoped endpoint query")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = fmt.Fprintf(w, `{"inventories":[%s],"total":1}`, row)
	}
	return e
}

func (e *endpointFixture) row(path, q string) string {
	if path == api+"l3-networks/ip-ranges" && q == "l3NetworkUuid="+networkID {
		return e.pool
	}
	for _, m := range []struct{ vm, nic, address, uid string }{{machineID, userID, oldIP, machineUID}, {otherID, taskID, newIP, nextUID}} {
		if q == "uuid="+m.vm && path == api+vmPath {
			state := e.oldState
			if m.vm == otherID {
				state = e.newState
			}
			return fmt.Sprintf(`{"uuid":%q,"state":%q,"vmNics":[{"uuid":%q,"vmInstanceUuid":%q,"l3NetworkUuid":%q,"ip":%q,"state":%q}]}`,
				m.vm, state, m.nic, m.vm, networkID, m.address, e.nicState)
		}
		if q != "resourceUuid="+m.vm {
			continue
		}
		switch path {
		case api + "accounts/resources/refs":
			return fmt.Sprintf(`{"resourceUuid":%q,"resourceType":"VmInstanceVO","accountUuid":%q}`, m.vm, e.accountOwner)
		case api + "user-tags":
			return fmt.Sprintf(`{"resourceUuid":%q,"resourceType":"VmInstanceVO","tag":%q}`, m.vm, ownerPrefix+"cluster::"+m.uid+e.tagSuffix)
		}
	}
	return ""
}

func TestZSvirtEndpointInventory(t *testing.T) {
	for name, tc := range map[string]struct {
		from, to string
		want     c.Reason
	}{
		"basic":            {"", "", c.NoFailure},
		"only port group":  {endpointBasic, "PortGroup", c.Unsupported},
		"vpc":              {endpointBasic, "L3VpcNetwork", c.Unsupported},
		"public":           {"Private", "Public", c.Unsupported},
		"IPAM off":         {`"enableIPAM":true`, `"enableIPAM":false`, c.Unsupported},
		"unknown system":   {`"system":false,`, "", c.Unsupported},
		"foreign provider": {otherID, "unknown", c.Conflict},
		"pool mismatch":    {"192.0.2.100", "192.0.2.90", c.Conflict},
	} {
		t.Run(name, func(t *testing.T) {
			f := newEndpointFixture(t)
			f.run(t, func(ctx context.Context, s c.Compute) {
				// Exercise the fresh inventory read after initial session preflight.
				f.network = strings.Replace(f.network, tc.from, tc.to, 1)
				inv := s.(frontend.Inventory)
				n, r := inv.Network(ctx, f.key)
				if r != tc.want {
					t.Fatalf("unexpected reason %v", r)
				}
				if r == c.NoFailure && (n.Type != endpointBasic || !n.Userdata || !n.DHCP || len(n.Ranges) != 1 || n.Ranges[0].Start != "192.0.2.100") {
					t.Fatal("incomplete inventory")
				}
				wrong := f.key
				wrong.Scope.Project = "other"
				if _, r = inv.Network(ctx, wrong); r != c.ScopeMismatch {
					t.Fatal("cross-project read")
				}
			})
		})
	}
}
