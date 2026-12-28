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
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/terraform-zstack-modules/zsphere-sdk-go/pkg/param"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/task"
)

const machineUID = "machine"
const jobPath = api + "api-jobs/" + taskID

func (f *fixture) request() c.CreateRequest {
	return c.CreateRequest{
		Operation: c.Operation{ID: taskID, Action: c.Create, Binding: c.Binding{
			Scope: f.profile.Scope, ClusterUID: "cluster", MachineUID: machineUID, VMUUID: machineID}},
		Name: "node", NetworkID: networkID, ImageID: imageID, CPU: 2, MemoryBytes: 4 << 30, RootDiskGiB: 60, Bootstrap: c.NewBootstrap([]byte("test-data")),
	}
}

func checkCreate(t *testing.T, r *http.Request, want c.CreateRequest) {
	t.Helper()
	var p param.CreateVmInstanceParam
	if r.Method != http.MethodPost || r.URL.Path != api+vmPath || r.Header.Get("X-Job-UUID") != taskID ||
		json.NewDecoder(r.Body).Decode(&p) != nil {
		t.Error("wrong create request or job ID")
		return
	}
	d := p.Params
	if d.ResourceUuid == nil || *d.ResourceUuid != machineID || d.ImageUuid == nil || *d.ImageUuid != imageID ||
		d.RootDiskSize == nil || *d.RootDiskSize != 60<<30 || !slices.Equal(d.L3NetworkUuids, []string{networkID}) ||
		!slices.Equal(p.UserTags, []string{"capz-owner::cluster::machine"}) ||
		!slices.Equal(p.SystemTags, []string{"userdata::" + base64.StdEncoding.EncodeToString(want.Bootstrap.Bytes())}) {
		t.Error("incorrect binding or bootstrap")
	}
	if want.OfferingID != "" {
		if d.InstanceOfferingUuid == nil || *d.InstanceOfferingUuid != want.OfferingID || d.MemorySize != nil || d.CpuNum != nil {
			t.Error("incorrect offering")
		}
	} else if d.InstanceOfferingUuid != nil || d.CpuNum == nil || *d.CpuNum != want.CPU || d.MemorySize == nil || *d.MemorySize != want.MemoryBytes {
		t.Error("incorrect explicit sizing")
	}
}

func TestSubmit(t *testing.T) {
	for _, tc := range []struct {
		name           string
		status         int
		body, location string
		outcome        c.Outcome
		id             string
	}{
		{"immediate", 200, `{"inventory":{"uuid":"` + machineID + `"}}`, "", c.Completed, ""},
		{"offering", 202, "", jobPath, c.Accepted, taskID},
		{"body", 202, `{"location":"https://%s` + jobPath + `"}`, "", c.Accepted, taskID},
		{"foreign receipt", 202, "", api + "api-jobs/" + otherID, c.Unknown, taskID},
		{"missing receipt", 202, "", "", c.Unknown, taskID},
		{"wrong resource", 200, `{"inventory":{"uuid":"` + otherID + `"}}`, "", c.Unknown, taskID},
		{"failed", 200, `{"success":false,"inventory":{"uuid":"` + machineID + `"}}`, "", c.Unknown, taskID},
		{"disconnect", 0, "", "", c.Unknown, taskID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture()
			req := f.request()
			if tc.name == "offering" {
				req.OfferingID = otherID
				req.CPU = 0
				req.MemoryBytes = 0
			}
			f.extra = func(w http.ResponseWriter, r *http.Request) {
				checkCreate(t, r, req)
				if tc.status == 0 {
					panic(http.ErrAbortHandler)
				}
				if tc.location != "" {
					w.Header().Set("Location", "https://"+r.Host+tc.location)
				}
				w.WriteHeader(tc.status)
				if tc.name == "body" {
					_, _ = fmt.Fprintf(w, tc.body, r.Host)
				} else {
					_, _ = fmt.Fprint(w, tc.body)
				}
			}
			f.run(t, func(ctx context.Context, s c.Compute) {
				got := s.CreateVM(ctx, req)
				if got.Outcome() != tc.outcome || got.TaskID() != tc.id {
					t.Fatalf("unexpected receipt %+v", got)
				}
			})
			if f.writes.Load() != 1 {
				t.Fatalf("submitted %d times", f.writes.Load())
			}
		})
	}
}

func TestRejectBeforeSubmission(t *testing.T) {
	f := newFixture()
	f.run(t, func(ctx context.Context, s c.Compute) {
		for _, mutate := range []func(*c.CreateRequest){
			func(r *c.CreateRequest) { r.Operation.ID = machineID },
			func(r *c.CreateRequest) { r.Operation.Binding.Scope.Project = "foreign" },
			func(r *c.CreateRequest) { r.Operation.Binding.MachineUID = "uid::injected" },
			func(r *c.CreateRequest) { r.RootDiskGiB = 1 << 40 },
			func(r *c.CreateRequest) { r.NetworkID = otherID },
			func(r *c.CreateRequest) { r.FixedIP = "192.0.2.10" },
		} {
			req := f.request()
			mutate(&req)
			if s.CreateVM(ctx, req).Outcome() != c.Rejected {
				t.Error("unsafe create")
			}
		}
		if s.QueryTask(ctx, f.request().Operation, otherID).Outcome() != c.Rejected {
			t.Error("foreign job")
		}
	})
	if f.writes.Load() != 0 {
		t.Error("unexpected mutation")
	}
}

func TestQueryTask(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		body    string
		outcome c.Outcome
	}{
		{"processing", 202, "{}", c.Accepted},
		{"complete", 200, `{"inventory":{"uuid":"` + machineID + `"}}`, c.Completed},
		{"wrong VM", 200, `{"inventory":{"uuid":"` + otherID + `"}}`, c.Unknown},
		{"failure", 503, `{"error":{"code":"SYS.1000"}}`, c.Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture()
			f.extra = func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != jobPath {
					t.Error("wrong job lookup")
				}
				w.WriteHeader(tc.status)
				_, _ = fmt.Fprint(w, tc.body)
			}
			f.run(t, func(ctx context.Context, s c.Compute) {
				got := s.QueryTask(ctx, f.request().Operation, taskID)
				if got.Outcome() != tc.outcome || got.TaskID() != taskID {
					t.Fatalf("unexpected poll %+v", got)
				}
			})
		})
	}
}

func TestExpiredJobReadsOriginalBinding(t *testing.T) {
	for _, tc := range []struct {
		name, vm, account, tag string
		phase                  task.Phase
	}{
		{"owned", machineID, accountID, machineUID, task.Confirmed},
		{"same name", otherID, accountID, machineUID, task.Blocked},
		{"foreign project", machineID, otherID, machineUID, task.Blocked},
		{"foreign owner", machineID, accountID, "other", task.Blocked},
		{"not visible", "", accountID, machineUID, task.Uncertain},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture()
			var reads, polls atomic.Int32
			f.extra = func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Error("unexpected write")
				}
				q := r.URL.Query().Get("q")
				switch r.URL.Path {
				case jobPath:
					polls.Add(1)
					w.WriteHeader(http.StatusNotFound)
				case api + vmPath:
					reads.Add(1)
					if q != "uuid="+machineID {
						t.Error("not an exact VM lookup")
					}
					if tc.vm == "" {
						_, _ = fmt.Fprint(w, `{"inventories":[]}`)
						return
					}
					_, _ = fmt.Fprintf(w, `{"inventories":[{"uuid":%q,"name":"node","state":"Running","vmNics":[{"vmInstanceUuid":%q,"l3NetworkUuid":%q,"ip":"192.0.2.10"}]}]}`, tc.vm, tc.vm, networkID)
				case api + "accounts/resources/refs", api + "user-tags":
					if q != "resourceUuid="+machineID {
						t.Error("not an exact owner lookup")
					}
					_, _ = fmt.Fprintf(w, `{"inventories":[{"resourceUuid":%q,"resourceType":"VmInstanceVO","accountUuid":%q,"tag":"capz-owner::cluster::%s"}]}`, machineID, tc.account, tc.tag)
				default:
					t.Error("unexpected path")
				}
			}
			f.run(t, func(ctx context.Context, s c.Compute) {
				intent := task.Intent{Operation: f.request().Operation}
				caps, reason := s.Capabilities(ctx, f.profile.Scope, networkID)
				if reason != c.NoFailure {
					t.Fatal(reason)
				}
				o := task.Resume(intent, taskID).Observe(ctx, s, caps, intent, time.Now())
				if o.Phase() != tc.phase {
					t.Fatalf("phase %d reason %d", o.Phase(), o.Reason())
				}
				if tc.phase == task.Confirmed {
					vm, ok := o.Instance(intent)
					if !ok || !vm.Protected || !vm.Running || !slices.Equal(vm.Addresses, []string{"192.0.2.10"}) {
						t.Error("binding or network evidence was lost")
					}
				}
				if tc.phase == task.Uncertain {
					_ = o.Observe(ctx, s, caps, intent, o.NextCheck())
					if reads.Load() != 2 {
						t.Error("did not continue with instance reads")
					}
				} else if reads.Load() != 1 {
					t.Error("wrong VM read count")
				}
			})
			if polls.Load() != 1 || f.writes.Load() != 0 {
				t.Error("replayed job or mutation")
			}
		})
	}
}
