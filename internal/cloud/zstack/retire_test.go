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
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/types"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
)

const (
	running  = "Running"
	recycled = "Destroyed"
	absent   = "absent"
	finalAPI = "example.APIExpungeVmInstanceMsg"
)

type retirementFixture struct {
	*fixture
	op                    c.Operation
	controls              Retirement
	state                 atomic.Value
	attempted             atomic.Bool
	deletes, audits       atomic.Int32
	deleteStatus          int
	wrongOwner, duplicate bool
	proof                 *RemovalRecord
	auditAccount          string
}

func newRetirement(t *testing.T) *retirementFixture {
	t.Helper()
	h := &retirementFixture{fixture: newFixture(), deleteStatus: http.StatusAccepted, auditAccount: accountID}
	h.op = h.request().Operation
	h.op.Action = c.Retire
	h.state.Store(running)
	h.controls.Claim = func(_ context.Context, op c.Operation) c.Decision {
		if op != h.op {
			return c.Denied
		}
		if h.attempted.CompareAndSwap(false, true) {
			return c.Allowed
		}
		return c.Unverified
	}
	h.controls.Removal = func(_ context.Context, b c.Binding) (RemovalRecord, bool) {
		if h.proof == nil || b != h.op.Binding {
			return RemovalRecord{}, false
		}
		return *h.proof, true
	}
	h.extra = func(w http.ResponseWriter, r *http.Request) { h.backend(t, w, r) }
	return h
}

func (h *retirementFixture) backend(t *testing.T, w http.ResponseWriter, r *http.Request) {
	b := h.op.Binding
	q := r.URL.Query()
	switch r.Method + " " + r.URL.Path {
	case "GET " + api + vmPath:
		if q.Get("q") != "uuid="+machineID {
			t.Error("unscoped query")
		}
		switch state := h.state.Load().(string); state {
		case absent:
			_, _ = fmt.Fprint(w, `{"inventories":[]}`)
		case "404":
			w.WriteHeader(http.StatusNotFound)
		default:
			vm := fmt.Sprintf(`{"uuid":%q,"state":%q,"allVolumes":[{"uuid":%q,"type":"Data"}]}`, machineID, state, otherID)
			if h.duplicate {
				vm += "," + vm
			}
			_, _ = fmt.Fprintf(w, `{"inventories":[%s]}`, vm)
		}
	case "GET " + api + "accounts/resources/refs":
		_, _ = fmt.Fprintf(w, `{"inventories":[{"resourceUuid":%q,"resourceType":"VmInstanceVO","accountUuid":%q}]}`, machineID, accountID)
	case "GET " + api + "user-tags":
		if h.wrongOwner {
			b.MachineUID = "other"
		}
		_, _ = fmt.Fprintf(w, `{"inventories":[{"resourceUuid":%q,"resourceType":"VmInstanceVO","tag":%q}]}`, machineID, marker(b))
	case "GET " + api + "zwatch/audit-records":
		h.audits.Add(1)
		if h.auditAccount == "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if !slices.Equal(q["q"], []string{"requestUuid=" + taskID, "resourceUuid=" + machineID}) ||
			q.Get("fields") == "" || strings.Contains(q.Get("fields"), "Dump") {
			t.Error("unrestricted audit")
		}
		_, _ = fmt.Fprintf(w, `{"total":1,"inventories":[{"operatorAccountUuid":%q,"resourceUuid":%q,
    "resourceType":"VmInstanceVO","requestUuid":%q,"apiName":%q,"success":true}]}`, h.auditAccount, machineID, taskID, finalAPI)
	case "DELETE " + api + vmPath + "/" + machineID:
		h.deletes.Add(1)
		if r.URL.RawQuery != "deleteMode=Permissive" || r.ContentLength != 0 || !h.attempted.Load() {
			t.Error("unapproved destruction")
		}
		h.reply(t, w)
	default:
		t.Error("unexpected endpoint including shared resource or expunge")
		w.WriteHeader(http.StatusForbidden)
	}
}

func (h *retirementFixture) reply(t *testing.T, w http.ResponseWriter) {
	if h.deleteStatus == 0 {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error("hijack failed")
			return
		}
		_ = conn.Close()
		return
	}
	w.WriteHeader(h.deleteStatus)
	switch h.deleteStatus {
	case http.StatusAccepted:
		_, _ = fmt.Fprintf(w, `{"location":"/zstack/v1/api-jobs/%s"}`, taskID)
	case http.StatusOK:
		h.state.Store(recycled)
		_, _ = fmt.Fprint(w, `{}`)
	default:
		_, _ = fmt.Fprint(w, `{"error":"private"}`)
	}
}

// Exercise the actual lifecycle opener through the restricted identity pool.
func (h *retirementFixture) run(t *testing.T, fn func(context.Context, c.Compute)) error {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.serve(t, w, r) }))
	defer srv.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	scope := h.profile.Scope
	key := types.NamespacedName{Namespace: scope.Namespace, Name: "credential"}
	reg := identity.Registration{Tenant: scope.Namespace, Scope: scope, Endpoint: srv.URL, VersionVerified: true, Credential: key,
		CA: types.NamespacedName{Namespace: scope.Namespace, Name: "ca"}}
	open := NewLifecycleOpen(func(context.Context, c.Scope, string, string) Profile { return h.profile }, h.controls)
	pool, err := identity.NewPool(secrets{ca: ca}, func(context.Context, identity.Request) (identity.Registration, error) { return reg, nil }, open, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	req := identity.Request{Namespace: scope.Namespace, Platform: scope.Platform, Project: scope.Project, NetworkID: networkID, ConnectionSecret: key, Bound: &scope}
	return pool.WithSession(t.Context(), req, fn)
}

func (h *retirementFixture) retire(t *testing.T) c.Receipt {
	t.Helper()
	var receipt c.Receipt
	if err := h.run(t, func(ctx context.Context, s c.Compute) { receipt = s.(c.Retirer).RetireVM(ctx, h.op) }); err != nil {
		t.Fatal(err)
	}
	return receipt
}

func TestRetireOnce(t *testing.T) {
	h := newRetirement(t)
	r := h.retire(t)
	if r.Outcome() != c.Accepted || r.TaskID() != taskID {
		t.Fatal("job not recorded")
	}
	if h.retire(t).Outcome() != c.Unknown {
		t.Fatal("still live, cannot assume completion")
	}
	h.state.Store(recycled)
	for range 2 {
		if h.retire(t).Outcome() != c.Completed {
			t.Fatal("recycled VM not recognized")
		}
	}
	if h.deletes.Load() != 1 {
		t.Fatal("unexpected repeated deletion")
	}
}

func TestSynchronousRetirement(t *testing.T) {
	h := newRetirement(t)
	h.deleteStatus = http.StatusOK
	if h.retire(t).Outcome() != c.Completed || h.deletes.Load() != 1 {
		t.Fatal("missing recycle readback")
	}
}

func TestRetireFailureRequiresReadback(t *testing.T) {
	for status, reason := range map[int]c.Reason{0: c.TransportFailure, 403: c.PermissionDenied, 429: c.RateLimited, 504: c.Timeout} {
		h := newRetirement(t)
		h.deleteStatus = status
		if r := h.retire(t); r.Outcome() != c.Unknown || r.Reason() != reason {
			t.Errorf("incorrect receipt after status %d", status)
		}
		if h.retire(t).Outcome() != c.Unknown {
			t.Error("unconfirmed operation was resubmitted")
		}
		for state, want := range map[string]c.Outcome{running: c.Unknown, absent: c.Unknown, recycled: c.Completed} {
			h.state.Store(state)
			if err := h.run(t, func(ctx context.Context, s c.Compute) {
				if s.QueryTask(ctx, h.op, "").Outcome() != want {
					t.Errorf("incorrect recovery for %s", state)
				}
			}); err != nil {
				t.Fatal(err)
			}
		}
		if h.deletes.Load() != 1 {
			t.Error("unexpected retries")
		}
	}
}

func TestRetirementBlocked(t *testing.T) {
	for label, mutate := range map[string]func(*retirementFixture){
		"policy": func(h *retirementFixture) { h.controls.Claim = nil },
		"unauthorized": func(h *retirementFixture) {
			h.controls.Claim = func(context.Context, c.Operation) c.Decision { return c.Denied }
		},
		"ambiguous":   func(h *retirementFixture) { h.duplicate = true },
		"wrongOwner":  func(h *retirementFixture) { h.wrongOwner = true },
		"transition":  func(h *retirementFixture) { h.state.Store("Destroying") },
		"missing":     func(h *retirementFixture) { h.state.Store(absent) },
		"wrongScope":  func(h *retirementFixture) { h.op.Binding.Scope.ConnectionID = "foreign-connection" },
		"wrongAction": func(h *retirementFixture) { h.op.Action = c.Create },
	} {
		t.Run(label, func(t *testing.T) {
			h := newRetirement(t)
			mutate(h)
			r := h.retire(t)
			if r.Outcome() == c.Completed || r.Outcome() == c.Accepted || h.deletes.Load() != 0 || h.attempted.Load() {
				t.Fatal("unsafe retirement")
			}
		})
	}
	h := newRetirement(t)
	h.permission[h.profile.APIs[c.VMRetire][0]] = "Deny"
	err := h.run(t, func(context.Context, c.Compute) { t.Error("dispatched without permission") })
	if err != identity.ErrPermissionDenied || h.deletes.Load() != 0 {
		t.Error("failed permission check")
	}
}

func TestConfirmedRemovalRequiresIndependentProof(t *testing.T) {
	for _, tc := range []struct {
		state  string
		mutate func(*retirementFixture)
		want   c.Reason
	}{
		{absent, func(h *retirementFixture) { h.proof = nil }, c.NotFound},
		{"404", nil, c.NotFound},
		{absent, func(h *retirementFixture) { h.proof.Binding.ClusterUID = "foreign-cluster" }, c.Conflict},
		{absent, func(h *retirementFixture) { h.proof.APIName = "APIDestroyVmInstanceMsg" }, c.Unsupported},
		{absent, func(h *retirementFixture) { h.auditAccount = otherID }, c.Conflict},
		{absent, func(h *retirementFixture) { h.auditAccount = "" }, c.PermissionDenied},
		{absent, nil, c.NoFailure},
	} {
		h := newRetirement(t)
		h.state.Store(tc.state)
		h.proof = &RemovalRecord{Binding: h.op.Binding, AccountUUID: accountID, RequestUUID: taskID, APIName: finalAPI}
		if tc.mutate != nil {
			tc.mutate(h)
		}
		if err := h.run(t, func(ctx context.Context, s c.Compute) {
			instances, reason := s.LookupVM(ctx, h.op.Binding)
			if reason != tc.want {
				t.Fatalf("wrong readback reason %v, expected %v", reason, tc.want)
			}
			if tc.want == c.NoFailure {
				if len(instances) != 1 || instances[0].State != c.ConfirmedRemoved || !instances[0].Protected || h.audits.Load() != 1 {
					t.Error("unconfirmed removal")
				}
			} else if len(instances) != 0 {
				t.Error("invisible instance treated as removed")
			}
		}); err != nil {
			t.Fatal(err)
		}
		if h.deletes.Load() != 0 {
			t.Error("unsafe observation")
		}
	}
}
