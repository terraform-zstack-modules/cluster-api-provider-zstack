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
	"fmt"
	"net/http"
	"slices"
	"testing"

	"github.com/zstackio/zstack-sdk-go-v2/pkg/param"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

const workerName = "worker"

func (f *fixture) request() c.CreateRequest {
	b := c.Binding{Scope: f.profile.Scope, ClusterUID: "cluster", MachineUID: workerName, VMUUID: machineID}
	return c.CreateRequest{Operation: c.Operation{Action: c.Create, ID: "intent", Binding: b},
		Name: workerName, NetworkID: networkID, ImageID: imageID, CPU: 2, MemoryBytes: 4 << 30, RootDiskGiB: 32,
		Bootstrap: c.NewBootstrap([]byte("abc"))}
}

func TestCreateWire(t *testing.T) {
	for _, offering := range []bool{false, true} {
		f := newFixture()
		req := f.request()
		if offering {
			req.CPU, req.MemoryBytes, req.OfferingID = 0, 0, otherID
		}
		f.extra = func(w http.ResponseWriter, r *http.Request) {
			var input param.CreateVmInstanceParam
			if r.Method != http.MethodPost || r.URL.Path != api+vmPath || json.NewDecoder(r.Body).Decode(&input) != nil {
				t.Error("invalid create request")
				return
			}
			if !slices.Equal(input.SystemTags, []string{"userdata::YWJj"}) || !slices.Equal(input.UserTags, []string{"capz-owner::cluster::worker"}) {
				t.Error("unexpected bootstrap encoding or owner marker")
			}
			p := input.Params
			if p.ResourceUuid == nil || *p.ResourceUuid != machineID || p.ImageUuid == nil || *p.ImageUuid != imageID || p.Name != workerName ||
				p.RootDiskSize == nil || *p.RootDiskSize != 32<<30 || !slices.Equal(p.L3NetworkUuids, []string{networkID}) {
				t.Error("wrong instance parameters")
			}
			if offering {
				if p.InstanceOfferingUuid == nil || *p.InstanceOfferingUuid != otherID || p.CpuNum != nil || p.MemorySize != nil {
					t.Error("wrong offering")
				}
			} else if p.InstanceOfferingUuid != nil || p.CpuNum == nil || *p.CpuNum != 2 || p.MemorySize == nil || *p.MemorySize != 4<<30 {
				t.Error("wrong sizing")
			}
			w.WriteHeader(http.StatusAccepted)
			_, _ = fmt.Fprintf(w, `{"location":"https://%s/zstack/v1/api-jobs/%s"}`, r.Host, taskID)
		}
		f.run(t, func(ctx context.Context, s c.Compute) {
			receipt := s.CreateVM(ctx, req)
			if receipt.Outcome() != c.Accepted || receipt.TaskID() != taskID {
				t.Fatalf("missing task: %v", receipt.Reason())
			}
		})
		if f.writes.Load() != 1 {
			t.Error("expected one post")
		}
	}
}

func TestInvalidRequestsNeverWrite(t *testing.T) {
	f := newFixture()
	f.run(t, func(ctx context.Context, s c.Compute) {
		for _, mutate := range []func(*c.CreateRequest){
			func(r *c.CreateRequest) { r.Operation.Binding.Scope.ConnectionID = "different" },
			func(r *c.CreateRequest) { r.Operation.Binding.VMUUID = "../unsafe" },
			func(r *c.CreateRequest) { r.NetworkID = otherID },
			func(r *c.CreateRequest) { r.RootDiskGiB = 1 << 34 },
			func(r *c.CreateRequest) { r.FixedIP = "192.0.2.1" },
			func(r *c.CreateRequest) { r.Bootstrap = c.NewBootstrap(make([]byte, 65)) },
		} {
			req := f.request()
			mutate(&req)
			if s.CreateVM(ctx, req).Outcome() != c.Rejected {
				t.Error("unsafe request passed validation")
			}
		}
	})
	if f.writes.Load() != 0 {
		t.Error("invalid request submitted")
	}
}

func TestLostReceiptNeverRetries(t *testing.T) {
	for _, tc := range []struct {
		code   int
		body   string
		reason c.Reason
	}{
		{0, "", c.TransportFailure},
		{429, `{"error":"private"}`, c.RateLimited},
		{401, "", c.CredentialExpired},
		{403, "", c.PermissionDenied},
		{504, "", c.Timeout},
		{200, `{"inventory":{"uuid":"foreign"}}`, c.InvalidResponse},
		{202, `{"inventory":{"uuid":"66666666666666666666666666666666"}}`, c.InvalidResponse},
		{202, `{"location":"https://other.invalid/zstack/v1/api-jobs/88888888888888888888888888888888"}`, c.InvalidResponse},
		{202, `{"location":"/zstack/v1/api-jobs/invalid?private=1"}`, c.InvalidResponse},
	} {
		f := newFixture()
		f.extra = func(w http.ResponseWriter, _ *http.Request) {
			if tc.code == 0 {
				conn, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error("hijack failed")
					return
				}
				_ = conn.Close()
				return
			}
			w.WriteHeader(tc.code)
			_, _ = fmt.Fprint(w, tc.body)
		}
		f.run(t, func(ctx context.Context, s c.Compute) {
			receipt := s.CreateVM(ctx, f.request())
			if receipt.Outcome() != c.Unknown || receipt.Reason() != tc.reason || receipt.TaskID() != "" {
				t.Errorf("status %d: unexpected receipt reason %v", tc.code, receipt.Reason())
			}
		})
		if f.writes.Load() != 1 {
			t.Error("submission replayed")
		}
	}
}

func TestReadbackRequiresProtectedOwner(t *testing.T) {
	const liveMatch = "running and protected"
	for _, tc := range []struct {
		label, vm, account, tag string
		want                    c.Reason
	}{
		{liveMatch, machineID, accountID, workerName, c.NoFailure},
		{"stopped", machineID, accountID, workerName, c.NoFailure},
		{"missing", "", accountID, workerName, c.NotFound},
		{"same-name", otherID, accountID, workerName, c.Conflict},
		{"account", machineID, otherID, workerName, c.Conflict},
		{"wrong-uid", machineID, accountID, "other", c.Conflict},
		{"duplicate", machineID, accountID, workerName, c.Conflict},
	} {
		t.Run(tc.label, func(t *testing.T) {
			f := newFixture()
			f.extra = func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Error("readback performed a write")
				}
				if r.URL.Path == api+vmPath {
					if r.URL.Query().Get("q") != "uuid="+machineID {
						t.Error("not queried by original UUID")
					}
					state := running
					if tc.label == "stopped" {
						state = "Stopped"
					}
					vm := fmt.Sprintf(`{"name":"worker","uuid":%q,"state":%q,"vmNics":[
      {"ip":"192.0.2.10","vmInstanceUuid":%q,"l3NetworkUuid":%q},
      {"ip":"192.0.2.11","vmInstanceUuid":%q,"l3NetworkUuid":%q}]}`, tc.vm, state, machineID, networkID, otherID, networkID)
					if tc.vm == "" {
						vm = ""
					}
					if tc.label == "duplicate" {
						vm += "," + vm
					}
					_, _ = fmt.Fprintf(w, `{"inventories":[%s]}`, vm)
					return
				}
				if r.URL.Query().Get("q") != "resourceUuid="+machineID {
					t.Error("unscoped evidence")
				}
				switch r.URL.Path {
				case api + "accounts/resources/refs":
					_, _ = fmt.Fprintf(w, `{"inventories":[{"resourceUuid":%q,"resourceType":"VmInstanceVO","accountUuid":%q}]}`, machineID, tc.account)
				case api + "user-tags":
					_, _ = fmt.Fprintf(w, `{"inventories":[{"resourceUuid":%q,"resourceType":"VmInstanceVO","tag":"capz-owner::cluster::%s"}]}`, machineID, tc.tag)
				default:
					t.Error("unexpected task query")
				}
			}
			f.run(t, func(ctx context.Context, s c.Compute) {
				op := f.request().Operation
				instances, reason := s.LookupVM(ctx, op.Binding)
				if reason != tc.want {
					t.Fatalf("got %v, want %v", reason, tc.want)
				}
				receipt := s.QueryTask(ctx, op, taskID)
				if tc.want != c.NoFailure {
					if len(instances) != 0 || receipt.Outcome() != c.Unknown || receipt.Reason() != tc.want {
						t.Error("unsafe recovery")
					}
					return
				}
				if len(instances) != 1 || instances[0].State != c.Present || instances[0].Running != (tc.label == liveMatch) || !instances[0].Protected || !slices.Equal(instances[0].Addresses, []string{"192.0.2.10"}) ||
					receipt.Outcome() != c.Completed {
					t.Error("missing verified instance")
				}
				op.Action = c.Retire
				if s.QueryTask(ctx, op, "").Outcome() != c.Unknown {
					t.Error("presence is not a retirement receipt")
				}
			})
		})
	}
}

func TestReservedAddressCreate(t *testing.T) {
	for _, tc := range []struct {
		ip   string
		want c.Outcome
	}{{hostIP, c.Completed}, {"10.20.0.11", c.Unknown}} {
		h := endpointFixture(t)
		h.observedIP = tc.ip
		err := h.dispatch(t, func(ctx context.Context, s c.Compute) {
			if s.CreateVM(ctx, h.req).Outcome() != tc.want {
				t.Error("unverified static IP result")
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		err = h.dispatch(t, func(ctx context.Context, s c.Compute) {
			if s.QueryTask(ctx, h.req.Operation, taskID).Outcome() != tc.want {
				t.Error("incorrect recovered address")
			}
		})
		if err != nil || h.writes.Load() != 1 || h.probes.Load() != 1 {
			t.Error("expected one availability check and atomic create")
		}
	}
}

func TestStaticIPRequiresFreshAuthorization(t *testing.T) {
	for label, mutate := range map[string]func(*networkFixture){
		"changed":        func(h *networkFixture) { h.changed = true },
		"foreignVM":      func(h *networkFixture) { h.req.Operation.Binding.VMUUID = otherID },
		"foreignProject": func(h *networkFixture) { h.reservation.Key.Scope.Project = "unrelated" },
		"wrongAddress":   func(h *networkFixture) { h.req.FixedIP = "10.20.0.12" },
		"denied":         func(h *networkFixture) { h.reservation.StaticIPAllowed = false },
		"missingIP":      func(h *networkFixture) { h.req.FixedIP = "" },
		"pending":        func(h *networkFixture) { h.reservation.FirstCreate = c.Operation{} },
		"occupied":       func(h *networkFixture) { h.availability = `{"available":false}` },
		"timeout":        func(h *networkFixture) { h.timeout = true },
	} {
		t.Run(label, func(t *testing.T) {
			h := endpointFixture(t)
			mutate(h)
			err := h.dispatch(t, func(ctx context.Context, s c.Compute) {
				r := s.CreateVM(ctx, h.req)
				if r.Outcome() == c.Completed || r.Outcome() == c.Accepted {
					t.Error("unsafe VM submission")
				}
			})
			if err != nil || h.writes.Load() != 0 {
				t.Error("unapproved static address")
			}
		})
	}
}
