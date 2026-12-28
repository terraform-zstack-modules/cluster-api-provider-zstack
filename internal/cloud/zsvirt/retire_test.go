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
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/types"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

const (
	retireCredential = "login"
	jobExpired       = "expired"
	recycledState    = "recycled"
	missingState     = "absent"
	delayedDisk      = "delayed"
)

const diskID = "99999999999999999999999999999999"

type retireFixture struct {
	*fixture
	op              c.Operation
	job             string
	response        string
	state           atomic.Value
	denied, claimed atomic.Bool
	deletes, polls  atomic.Int32
}

func newRetireFixture(t *testing.T, response string) *retireFixture {
	t.Helper()
	h := &retireFixture{fixture: newFixture(), response: response}
	h.op = vm.RetireOperation(h.request().Operation)
	job, ok := retireJob(h.op)
	if !ok || !uuid.MatchString(job.ID) || job.ID == taskID || job.ID == machineID {
		t.Fatal("not a distinct job UUID")
	}
	// The durable intent must recover the same job after a provider upgrade.
	if job.ID != "e3e40a6fafbb8ac1b5e6ed0da2e41c7b" {
		t.Fatal("retirement job mapping changed")
	}
	h.job = job.ID
	h.state.Store("live")
	h.extra = func(w http.ResponseWriter, r *http.Request) { h.handle(t, w, r) }
	return h
}

func (h *retireFixture) handle(t *testing.T, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	state := h.state.Load().(string)
	q := r.URL.Query().Get("q")
	switch r.Method + " " + r.URL.Path {
	case "DELETE " + api + vmPath + "/" + machineID:
		if h.deletes.Add(1) != 1 || !h.claimed.Load() || r.URL.RawQuery != "deleteMode=Permissive" || r.Header.Get("X-Job-UUID") != h.job || r.ContentLength > 0 {
			t.Error("unexpected destroy or mode")
		}
		switch h.response {
		case "lost":
			panic(http.ErrAbortHandler)
		case "synchronous destroy":
			_, _ = fmt.Fprint(w, "{}")
		case "destroy denied":
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprint(w, `{"error":{"code":"SYS.1000"}}`)
		default:
			w.Header().Set("Location", api+"api-jobs/"+h.job)
			w.WriteHeader(http.StatusAccepted)
		}
	case "GET " + api + "api-jobs/" + h.job:
		h.polls.Add(1)
		if state == jobExpired {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = fmt.Fprint(w, "{}")
	case "GET " + api + vmPath:
		if q != "uuid="+machineID {
			t.Error("unsafe VM selection")
		}
		_, _ = fmt.Fprint(w, retireInventory(state))
	case "GET " + api + "accounts/resources/refs", "GET " + api + "user-tags":
		id, kind, tag := machineID, vmType, marker(h.op.Binding)
		if q == "resourceUuid="+diskID {
			id, kind, tag = diskID, "VolumeVO", ""
		} else if q != "resourceUuid="+machineID {
			t.Error("unsafe ownership selection")
		}
		account := accountID
		if state == "foreign root" && id == diskID {
			account = otherID
		}
		if state == "retained" && id == diskID {
			tag = "retain"
		}
		if state == "wrong owner" && id == machineID {
			tag += "-unrelated"
		}
		if strings.HasSuffix(r.URL.Path, "/user-tags") && tag == "" {
			_, _ = fmt.Fprint(w, `{"inventories":[]}`)
			return
		}
		_, _ = fmt.Fprintf(w, `{"inventories":[{"resourceUuid":%q,"resourceType":%q,"tag":%q,"accountUuid":%q}]}`, id, kind, tag, account)
	default:
		t.Error("unexpected management operation")
		w.WriteHeader(http.StatusForbidden)
	}
}

func retireInventory(state string) string {
	if state == missingState {
		return `{"inventories":[]}`
	}
	vmState, diskState := "Running", "Ready"
	if state == delayedDisk || state == recycledState || state == jobExpired {
		vmState = "Destroyed"
	}
	if state == recycledState || state == jobExpired {
		diskState = "Deleted"
	}
	root := fmt.Sprintf(`{"uuid":%q,"vmInstanceUuid":%q,"rootImageUuid":%q,"type":"Root","state":"Enabled","status":%q,"isShareable":false}`, diskID, machineID, imageID, diskState)
	switch state {
	case "shared":
		root = strings.Replace(root, "false", "true", 1)
	case "missing flag":
		root = strings.Replace(root, "false", "null", 1)
	case "extra disk":
		root += ",{}"
	case "immediate policy":
		root = strings.Replace(root, "{", `{"deletionPolicy":"Direct",`, 1)
	}
	return fmt.Sprintf(`{"inventories":[{"uuid":%q,"state":%q,"rootVolumeUuid":%q,"allVolumes":[%s]}]}`, machineID, vmState, diskID, root)
}

func (h *retireFixture) connectLifecycle(t *testing.T) (vm.Retirement, identity.Request) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h.denied.Load() && r.URL.Path == api+"accounts/permissions/actions" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		h.serve(t, w, r)
	}))
	t.Cleanup(srv.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	scope := h.profile.Scope
	cred := types.NamespacedName{Namespace: scope.Namespace, Name: retireCredential}
	reg := identity.Registration{Scope: scope, Tenant: scope.Namespace, VersionVerified: true, Endpoint: srv.URL, Credential: cred, CA: types.NamespacedName{Namespace: scope.Namespace, Name: "ca"}}
	open := NewLifecycleOpen(func(context.Context, c.Scope, string, string) Profile { return h.profile }, Retirement{Claim: vm.ClaimRetirement})
	pool, err := identity.NewPool(secrets{ca: ca}, func(context.Context, identity.Request) (identity.Registration, error) { return reg, nil }, open, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := pool.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	service := vm.Retirement{Sessions: pool, Authorize: func(context.Context, c.Binding) c.Decision { return c.Allowed },
		Claim: func(_ context.Context, claim vm.RetireClaim) c.Decision {
			if claim.Operation != h.op || claim.RootVolumeUUID != diskID {
				t.Error("incorrect durable claim")
				return c.Denied
			}
			if !h.claimed.CompareAndSwap(false, true) {
				return c.Unverified
			}
			return c.Allowed
		}}
	return service, identity.Request{Namespace: scope.Namespace, Platform: scope.Platform, Project: scope.Project, NetworkID: networkID, ConnectionSecret: cred, Bound: &scope}
}

func (h *retireFixture) record() vm.CreateRecord {
	record := vm.CreateRecord{ConnectionSecret: retireCredential, State: vm.Claimed}
	record.Intent.Operation = h.request().Operation
	record.Parameters.NetworkID = networkID
	record.Parameters.ImageID = imageID
	return record
}

func TestRetireRecovery(t *testing.T) {
	for _, response := range []string{"async", "synchronous destroy", "lost", "destroy denied"} {
		t.Run(response, func(t *testing.T) {
			h := newRetireFixture(t, response)
			service, _ := h.connectLifecycle(t)
			result := service.Retire(t.Context(), h.record(), nil, "")
			if result.TaskID != h.job || result.Recycled || result.Reason != vm.RetirePending || h.deletes.Load() != 1 {
				t.Fatalf("expected one pending destroy, got %+v", result)
			}
			restarted, req := h.connectLifecycle(t)
			claim := &vm.RetireClaim{Operation: h.op, RootVolumeUUID: diskID}
			// Lost local status cannot reacquire the protected write.
			if restarted.Retire(t.Context(), h.record(), nil, "").Recycled {
				t.Fatal("live VM marked recycled")
			}
			for _, state := range []string{"live", missingState, delayedDisk, recycledState, jobExpired} {
				h.state.Store(state)
				done := state == recycledState || state == jobExpired
				result = restarted.Retire(t.Context(), h.record(), claim, "")
				if result.Recycled != done {
					t.Errorf("state %s: %+v", state, result)
				}
				err := restarted.Sessions.WithSession(t.Context(), req, func(ctx context.Context, s c.Compute) {
					receipt := s.QueryTask(ctx, h.op, h.job)
					if (receipt.Outcome() == c.Completed) != done || receipt.TaskID() != h.job {
						t.Errorf("%s: %+v", state, receipt)
					}
					if state == delayedDisk {
						if _, reason := s.LookupVM(ctx, h.op.Binding); reason != c.NotFound {
							t.Error("premature retirement")
						}
					}
				})
				if err != nil {
					t.Fatal(err)
				}
			}
			if h.deletes.Load() != 1 || h.polls.Load() != 5 {
				t.Error("unexpected replay or skipped job query")
			}
		})
	}
}

func TestRetirementFences(t *testing.T) {
	for _, state := range []string{missingState, "foreign root", "wrong owner", "shared", "extra disk", "missing flag", "retained", "immediate policy", "revoked"} {
		t.Run(state, func(t *testing.T) {
			h := newRetireFixture(t, "async")
			service, req := h.connectLifecycle(t)
			if err := service.Sessions.WithSession(t.Context(), req, func(ctx context.Context, s c.Compute) {
				if s.QueryTask(ctx, h.op, taskID).Outcome() != c.Rejected {
					t.Error("accepted creation job")
				}
				op := h.op
				op.Binding.Scope.Project = "another-project"
				if s.(c.Retirer).RetireVM(ctx, op).Outcome() != c.Rejected {
					t.Error("accepted another project")
				}
				if s.(c.Retirer).RetireVM(ctx, h.op).Outcome() != c.Rejected {
					t.Error("missing durable grant")
				}
			}); err != nil {
				t.Fatal(err)
			}
			h.state.Store(state)
			h.denied.Store(state == "revoked")
			result := service.Retire(t.Context(), h.record(), nil, "")
			if result.Recycled || h.claimed.Load() || h.deletes.Load() != 0 || h.polls.Load() != 0 {
				t.Error("unsafe retirement")
			}
		})
	}
}
