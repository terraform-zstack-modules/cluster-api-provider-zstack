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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

const (
	wantStarting = "Starting"
	wantStopping = "Stopping"
	wantRunning  = "Running"
	wantStopped  = "Stopped"
)

func TestPowerTransition(t *testing.T) {
	for _, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
		for _, tc := range []struct {
			action                     Action
			state                      string
			pending, complete, foreign bool
		}{
			{StopVM, wantStopping, true, false, false},
			{StartVM, wantStarting, true, false, false},
			{StopVM, wantRunning, true, false, false},
			{StartVM, wantStopped, true, false, false},
			{StopVM, wantStopped, false, true, false},
			{StartVM, wantRunning, false, true, false},
			{StopVM, wantStarting, false, false, false},
			{StartVM, wantStopping, false, false, false},
			{StopVM, "Unknown", false, false, false},
			{StopVM, "Missing", false, false, false},
			{StartVM, "Destroyed", false, false, false},
			{StartVM, wantStarting, false, false, true},
			{StopVM, wantStopping, false, false, true},
		} {
			t.Run(fmt.Sprintf("%s/%s/%s/foreign=%t", platform, tc.action, tc.state, tc.foreign), func(t *testing.T) {
				f := startFixture(t, platform)
				target := f.auth.Target
				target.Action, target.OperationID = tc.action, id(7)
				b := target.Create.Binding
				upstream := &syntheticAPI{site: f.auth.Site}
				server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch strings.TrimPrefix(r.URL.Path, "/zstack/v1/") {
					case "vm-instances":
						if r.Method != http.MethodGet || r.URL.Query().Get("q") != "uuid="+b.VMUUID {
							t.Error("wrong VM query")
						}
						if tc.state == "Missing" {
							_, _ = fmt.Fprint(w, `{"inventories":[]}`)
							return
						}
						_, _ = fmt.Fprintf(w, `{"inventories":[{"uuid":%q,"state":%q}]}`, b.VMUUID, tc.state)
					case "accounts/resources/refs", "user-tags":
						if r.Method != http.MethodGet || r.URL.Query().Get("q") != "resourceUuid="+b.VMUUID {
							t.Error("wrong owner query")
						}
						owner := b.MachineUID
						if tc.foreign {
							owner = "foreign"
						}
						_, _ = fmt.Fprintf(w, `{"inventories":[{"resourceUuid":%q,"resourceType":"VmInstanceVO","accountUuid":%q,"tag":"capz-owner::%s::%s"}]}`,
							b.VMUUID, upstream.site.AccountUUID, b.ClusterUID, owner)
					default:
						upstream.ServeHTTP(w, r)
					}
				}))
				defer server.Close()
				p := siteFixture(t, server, f.auth.Site, nil)
				ctx := t.Context()
				current := func() bool { return true }
				read := target
				read.Action, read.ReadOf = ReadOriginal, tc.action
				var result Result
				err := p.Access.WithOperation(ctx, p.API, p.open(read, current), p.Catalog.NetworkID, func(api c.Compute) error {
					var e error
					result, e = perform(ctx, api, Permit{}, Command{Target: read}, current)
					return e
				})
				if upstream.writes.Load() != 0 || upstream.checks.Load() != 1 {
					t.Fatal("unexpected write or missing logout")
				}
				if !tc.pending && !tc.complete {
					if err == nil {
						t.Fatal("accepted unknown, reversed or foreign transition")
					}
					return
				}
				if err != nil {
					t.Fatal("failed to observe original VM")
				}
				assertPowerRead(t, f.auth.Site, target, read, result, tc.state, tc.pending)
			})
		}
	}
}

func TestPowerPendingGuard(t *testing.T) {
	f := startFixture(t, c.Cloud)
	target := f.auth.Target
	target.Action, target.OperationID = StopVM, id(7)
	base := Evidence{Site: f.auth.Site, Create: target.Create, Outcome: c.Completed}
	v, err := powerProof(base, target, Result{Outcome: c.Accepted, TaskID: id(19)})
	if err != nil {
		t.Fatal("original stop")
	}
	read := target
	read.Action, read.ReadOf = ReadOriginal, StopVM
	pending := Result{PowerPending: true}
	if pending.recycleMatches(target) || pending.recycleMatches(f.auth.Target) {
		t.Fatal("pending on a write")
	}
	other := read
	other.OperationID = id(8)
	if _, err = powerProof(v, other, pending); err == nil {
		t.Fatal("accepted an unrelated task")
	}
	for _, bad := range []Result{{}, {PowerPending: true, Outcome: c.Completed}, {PowerPending: true, TaskID: id(19)}, {PowerPending: true, Instance: &c.Instance{}}} {
		if _, err = powerProof(v, read, bad); err == nil || bad.PowerPending && bad.recycleMatches(read) {
			t.Fatal("malformed pending observation")
		}
	}
	v.Stop.SessionRevoked = false
	if _, err = powerProof(v, read, pending); err == nil {
		t.Fatal("unverified original session")
	}
}

func assertPowerRead(t *testing.T, site Site, target, read Target, result Result, state string, pending bool) {
	t.Helper()
	base := Evidence{Site: site, Create: target.Create, Outcome: c.Completed}
	issued, err := powerProof(base, target, Result{Outcome: c.Accepted, TaskID: id(7)})
	if err != nil {
		t.Fatal("no original claim")
	}
	if _, err = powerProof(base, read, result); err == nil {
		t.Fatal("accepted unclaimed read")
	}
	got, err := powerProof(issued, read, result)
	if err != nil {
		t.Fatal("denied protected observation")
	}
	if pending {
		if got.Stop != issued.Stop || got.Start != issued.Start {
			t.Fatal("premature power proof")
		}
		if state == wantStarting || state == wantStopping {
			if result != (Result{PowerPending: true}) || !result.recycleMatches(read) {
				t.Fatal("pending result not explicit")
			}
		} else if result.Instance == nil || result.Instance.Running != (state == wantRunning) {
			t.Fatal("lost observed power state")
		}
		return
	}
	proof := got.Stop
	if target.Action == StartVM {
		proof = got.Start
	}
	if !proof.Completed || !proof.SessionRevoked || proof.TaskID != id(7) || proof.PowerState != state {
		t.Fatal("lost original power task")
	}
	if _, err = powerProof(got, read, Result{PowerPending: true}); err == nil {
		t.Fatal("completed evidence regressed")
	}
}
