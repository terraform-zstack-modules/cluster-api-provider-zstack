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

package zstack

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zstackio/zstack-sdk-go-v2/pkg/param"
	"k8s.io/apimachinery/pkg/types"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
)

const (
	hostIP        = "10.20.0.10"
	certType      = "CERTIFICATE"
	endpointField = "endpoint.host"
)

type networkFixture struct {
	*fixture
	reservation                                network.Reservation
	req                                        c.CreateRequest
	rangeID, availability, observedIP, vmState string
	probes                                     atomic.Int32
	timeout, changed                           bool
}

func endpointFixture(t *testing.T) *networkFixture {
	t.Helper()
	f := newFixture()
	r := f.request()
	r.FixedIP = hostIP
	reservation := network.Reservation{
		Key:      network.Key{Scope: f.profile.Scope, ClusterUID: r.Operation.Binding.ClusterUID, NetworkID: networkID},
		Endpoint: clusterv1.APIEndpoint{Host: hostIP, Port: 6443},
		ID:       "reservation", FirstCreate: r.Operation, ManagementCIDR: "10.10.0.0/24", NodeCIDR: "10.20.0.0/24",
		PodCIDR: "10.32.0.0/16", ServiceCIDR: "10.96.0.0/16", ValidUntil: time.Now().Add(time.Hour),
		RouteVerified: true, SANVerified: true, Exclusive: true, StaticIPAllowed: true,
	}
	h := &networkFixture{fixture: f, req: r, reservation: reservation, rangeID: networkID, availability: `{"available":true}`, observedIP: hostIP, vmState: running}
	f.extra = func(w http.ResponseWriter, r *http.Request) { h.serveNetwork(t, w, r) }
	return h
}

func (h *networkFixture) serveNetwork(t *testing.T, w http.ResponseWriter, r *http.Request) {
	switch r.Method + " " + r.URL.Path {
	case "GET " + api + "l3-networks/ip-ranges":
		if r.URL.Query().Get("q") != "l3NetworkUuid="+networkID {
			t.Error("not limited to verified L3 network")
		}
		_, _ = fmt.Fprintf(w, `{"inventories":[{"l3NetworkUuid":%q,"networkCidr":"10.20.0.0/24","ipVersion":4,
  "gateway":"10.20.0.1","startIp":"10.20.0.2","endIp":"10.20.0.254"}]}`, h.rangeID)
	case "GET " + api + "l3-networks/" + networkID + "/ip/" + hostIP + "/availability":
		h.probes.Add(1)
		if h.timeout {
			w.WriteHeader(http.StatusGatewayTimeout)
			return
		}
		_, _ = fmt.Fprint(w, h.availability)
	case "POST " + api + vmPath:
		var p param.CreateVmInstanceParam
		if json.NewDecoder(r.Body).Decode(&p) != nil ||
			!slices.Equal(p.SystemTags, []string{"userdata::YWJj", "staticIp::" + networkID + "::" + hostIP}) ||
			!slices.Equal(p.Params.L3NetworkUuids, []string{networkID}) || p.Params.ResourceUuid == nil || *p.Params.ResourceUuid != machineID {
			t.Error("non-atomic IP assignment")
		}
		_, _ = fmt.Fprintf(w, `{"inventory":{"uuid":%q}}`, machineID)
	case "GET " + api + vmPath:
		_, _ = fmt.Fprintf(w, `{"inventories":[{"uuid":%q,"state":%q,"vmNics":[{"ip":%q,"l3NetworkUuid":%q,"vmInstanceUuid":%q}]}]}`, machineID, h.vmState, h.observedIP, networkID, machineID)
	case "GET " + api + "accounts/resources/refs":
		_, _ = fmt.Fprintf(w, `{"inventories":[{"resourceUuid":%q,"resourceType":"VmInstanceVO","accountUuid":%q}]}`, machineID, accountID)
	case "GET " + api + "user-tags":
		_, _ = fmt.Fprintf(w, `{"inventories":[{"resourceUuid":%q,"resourceType":"VmInstanceVO","tag":%q}]}`, machineID, marker(h.req.Operation.Binding))
	default:
		t.Error("unexpected network side effect")
		w.WriteHeader(http.StatusForbidden)
	}
}

func (h *networkFixture) dispatch(t *testing.T, fn func(context.Context, c.Compute)) error {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.serve(t, w, r) }))
	defer srv.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: certType, Bytes: srv.Certificate().Raw})
	scope := h.profile.Scope
	key := types.NamespacedName{Namespace: scope.Namespace, Name: "credential"}
	reg := identity.Registration{Tenant: scope.Namespace, Scope: scope, Endpoint: srv.URL, VersionVerified: true, Credential: key,
		CA: types.NamespacedName{Namespace: scope.Namespace, Name: "ca"}}
	open := NewNetworkOpen(func(context.Context, c.Scope, string, string) Profile { return h.profile }, Retirement{},
		func(_ context.Context, k network.Key) (network.Reservation, c.Reason) {
			r := h.reservation
			if h.changed && h.probes.Load() > 0 {
				r.ID = "new-lease"
			}
			return r, c.NoFailure
		})
	pool, err := identity.NewPool(secrets{ca: ca}, func(context.Context, identity.Request) (identity.Registration, error) { return reg, nil }, open, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	req := identity.Request{Namespace: scope.Namespace, Platform: scope.Platform, Project: scope.Project, NetworkID: networkID, ConnectionSecret: key, Bound: &scope}
	return pool.WithSession(t.Context(), req, fn)
}

func TestNetworkPreflight(t *testing.T) {
	for _, tc := range []struct {
		mutate func(*networkFixture)
		field  string
		retry  bool
	}{
		{func(*networkFixture) {}, "", false},
		{func(h *networkFixture) { h.timeout = true }, endpointField, true},
		{func(h *networkFixture) { h.rangeID = otherID }, "network.id", false},
		{func(h *networkFixture) {
			h.availability = `{"available":false,"reason":"private"}`
			h.observedIP = "10.20.0.21"
		}, endpointField, false},
		{func(h *networkFixture) { h.availability = `{}` }, endpointField, false},
	} {
		h := endpointFixture(t)
		tc.mutate(h)
		err := h.dispatch(t, func(ctx context.Context, s c.Compute) {
			result := s.(network.Checker).Preflight(ctx, h.reservation.Key)
			if result.Ready() != (tc.field == "") || result.Field != tc.field || result.Recheck != tc.retry || strings.Contains(result.Reason, "private") {
				t.Error("incorrect endpoint preflight")
			}
		})
		if err != nil || h.writes.Load() != 0 {
			t.Fatal("preflight must be read only")
		}
	}
	h := endpointFixture(t)
	h.network = strings.Replace(h.network, "Userdata", "Unsupported", 1)
	err := h.dispatch(t, func(context.Context, c.Compute) { t.Error("unsupported bootstrap dispatched") })
	if err != identity.ErrBootstrapBlocked || h.writes.Load() != 0 {
		t.Error("unsupported network accepted")
	}
}

func TestReservedEndpointReconciliation(t *testing.T) {
	for _, tc := range []struct {
		state, ip string
		ready     bool
		want      c.InstanceState
	}{
		{running, hostIP, true, c.Present},
		{running, "10.20.0.13", false, c.NotVisible},
		{recycled, "", false, c.InRecycleBin},
	} {
		h := endpointFixture(t)
		h.availability = `{"available":false}`
		h.vmState, h.observedIP = tc.state, tc.ip
		err := h.dispatch(t, func(ctx context.Context, s c.Compute) {
			result := s.(network.Checker).Preflight(ctx, h.reservation.Key)
			if result.Ready() != tc.ready {
				t.Error("incorrect occupied endpoint classification")
			}
			instances, reason := s.LookupVM(ctx, h.req.Operation.Binding)
			if tc.want == c.NotVisible {
				if reason != c.Conflict || len(instances) != 0 {
					t.Error("wrong live address accepted")
				}
			} else if reason != c.NoFailure || len(instances) != 1 || instances[0].State != tc.want {
				t.Error("lost instance state")
			}
			if s.CreateVM(ctx, h.req).Outcome() != c.Rejected {
				t.Error("reused occupied address")
			}
		})
		if err != nil || h.writes.Load() != 0 {
			t.Error("unsafe reconciliation")
		}
	}
}
