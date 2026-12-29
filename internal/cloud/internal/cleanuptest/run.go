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

// Package cleanuptest runs both adapters against the same synthetic platform fault cases.
package cleanuptest

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/internal/cleanup"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

const retryCase = "lost before commit"
const lostCase = "lost"

const cancelCase = "cancel"
const nativeCase = "native"
const expiredCase = "credentials expired"

type actor struct {
	vm.CleanupEvidence
	isolated int
}

func (a *actor) Read(context.Context, vm.Delivery) (vm.CleanupEvidence, error) {
	return a.CleanupEvidence, nil
}
func (a *actor) Isolate(context.Context, vm.Delivery) error {
	a.isolated++
	a.Isolated = true
	a.DeliveryStopped = true
	return nil
}

type scenario struct {
	g           cleanup.Grant
	a           actor
	marker      string
	fault       string
	writes      atomic.Int32
	firstJob    atomic.Pointer[string]
	acceptedJob atomic.Pointer[string]
}

func (s *scenario) serve(t *testing.T, w http.ResponseWriter, r *http.Request) {
	d := s.g.Delivery
	id := d.Create.Binding.VMUUID
	tag := s.g.TagUUID
	q := r.URL.Query().Get("q")
	if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/zstack/v1/api-jobs/") {
		job := s.acceptedJob.Swap(nil)
		if job == nil || r.URL.RequestURI() != "/zstack/v1/api-jobs/"+*job {
			t.Error("unexpected deletion job")
		}
		_, _ = w.Write([]byte("{}"))
		return
	}
	switch r.Method + " " + strings.TrimPrefix(r.URL.Path, "/zstack/v1/") {
	case "GET vm-instances":
		if q != "uuid="+id {
			t.Error("wrong VM")
		}
		image := d.ImageID
		if s.fault == "image" {
			image = d.NetworkID
		}
		_, _ = fmt.Fprintf(w, `{"inventories":[{"uuid":%q,"state":"Running","imageUuid":%q,
 "vmNics":[{"l3NetworkUuid":%q,"vmInstanceUuid":%q}]}],"total":1}`, id, image, d.NetworkID, id)
	case "GET accounts/resources/refs":
		account := s.g.Account
		if s.fault == "foreign" {
			account = d.NetworkID
		}
		_, _ = fmt.Fprintf(w, `{"inventories":[{"resourceUuid":%q,
 "resourceType":"VmInstanceVO","accountUuid":%q}],"total":1}`, id, account)
	case "GET user-tags":
		_, _ = fmt.Fprintf(w, `{"inventories":[{"resourceUuid":%q,
 "resourceType":"VmInstanceVO","tag":%q}],"total":1}`, id, s.marker)
	case "GET system-tags":
		s.tags(t, w, q)
	case "DELETE tags/" + tag:
		job := r.Header.Get("X-Job-UUID")
		n := s.writes.Add(1)
		if s.fault == retryCase {
			if n == 1 {
				original := job
				s.firstJob.Store(&original)
			} else if n != 2 || job != *s.firstJob.Load() {
				t.Error("changed cleanup job")
			}
		} else if n != 1 {
			t.Error("duplicate write")
		}
		if r.URL.RawQuery != "deleteMode=Permissive" || len(job) != 32 ||
			job == d.Create.ID || r.ContentLength > 0 {
			t.Error("incorrect dispatch")
		}
		if s.fault == lostCase || s.fault == retryCase && n == 1 {
			job = "private-sentinel"
		} else {
			s.acceptedJob.Store(&job)
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = fmt.Fprintf(w, `{"location":"https://unused.invalid/zstack/v1/api-jobs/%s"}`, job)
	default:
		t.Error("unexpected endpoint")
		w.WriteHeader(http.StatusBadRequest)
	}
}

func (s *scenario) tags(t *testing.T, w http.ResponseWriter, q string) {
	id := s.g.Delivery.Create.Binding.VMUUID
	tag := s.g.TagUUID
	exact := q == "uuid="+tag
	if !exact && q != "resourceUuid="+id {
		t.Error("missing cleanup scope")
	}
	if s.fault == "denied" {
		http.Error(w, "private-sentinel", http.StatusForbidden)
		return
	}
	const row = `{"type":"System","uuid":%q,"resourceUuid":%q,"resourceType":"VmInstanceVO","inherent":%t,"tag":%q}`
	rows := []string{}
	if !exact {
		rows = append(rows, fmt.Sprintf(row, s.g.Delivery.ImageID, id, false, "hostname::test"))
	}
	if (s.writes.Load() == 0 || s.fault == retryCase && s.writes.Load() == 1) && (!exact || s.fault != "changed") {
		if s.fault == "neighbor" {
			id = s.g.Delivery.NetworkID
		}
		if s.fault == "reissued" {
			tag = s.g.Delivery.NetworkID
		}
		label := "userdata::private-sentinel"
		if s.fault == "residual tag" {
			label = "Userdata::private-sentinel"
		}
		item := fmt.Sprintf(row, tag, id, s.fault == "inherent", label)
		rows = append(rows, item)
		if s.fault == "ambiguous" {
			rows = append(rows, item)
		}
	}
	n := len(rows)
	if s.fault == "partial" {
		n++
	}
	_, _ = fmt.Fprintf(w, `{"inventories":[%s],"total":%d}`, strings.Join(rows, ","), n)
}

type Factory func(*testing.T, http.HandlerFunc, cleanup.Controls) vm.CleanupChannel

func Run(t *testing.T, g cleanup.Grant, marker string, open Factory) {
	t.Helper()
	g.ValidUntil = time.Now().Add(time.Hour)
	g.NodeUID = "node-uid"
	g.Access = "Gateway"
	g.FullRead = true
	g.AllowRemove = true
	g.AllowIsolate = true
	d := g.Delivery
	for _, fault := range []string{"consumed", cancelCase, retryCase, "zero tag", "job as tag", lostCase, "pending", "node", "issue", "unprotected",
		"expired", "revoked", "filtered", "unknown", "foreign", "image", "owner", "neighbor", "changed",
		"reissued", "inherent", "ambiguous", "partial", "denied", nativeCase, expiredCase,
		"unauthorized", "other issuance", "wrong project", "residual tag", "no isolation grant"} {
		t.Run(fault, func(t *testing.T) {
			s := &scenario{g: g, marker: marker, fault: fault}
			s.a.CleanupEvidence = vm.CleanupEvidence{Delivery: d, Protected: true, Outcome: vm.BootstrapConsumed,
				NodeUID: g.NodeUID, Guest: vm.CopyReadable, Platform: vm.CopyUnreadable}
			s.configure()
			calls := 0
			ch := open(t, func(w http.ResponseWriter, r *http.Request) { s.serve(t, w, r) },
				cleanup.Controls{Guest: &s.a, Resolve: func(context.Context, vm.Delivery) (cleanup.Grant, error) {
					calls++
					grant := s.g
					if fault == "revoked" && calls > 1 {
						grant.AllowRemove = false
					}
					return grant, nil
				}})
			switch {
			case fault == "consumed" || fault == cancelCase || fault == retryCase || fault == lostCase || fault == expiredCase ||
				(fault == nativeCase && d.Create.Binding.Scope.Platform == c.Cloud):
				s.lifecycle(t, ch)
			default:
				if err := ch.Isolate(t.Context(), d); err == nil || s.a.isolated != 0 {
					t.Error("unexpected isolation")
				}
				calls = 0
				if err := ch.Revoke(t.Context(), d); err == nil || strings.Contains(err.Error(), "private-sentinel") ||
					s.writes.Load() != 0 {
					t.Error("unsafe deletion or diagnostic")
				}
			}
		})
	}
}

func (s *scenario) configure() {
	switch s.fault {
	case cancelCase:
		s.g.Cancel = true
	case nativeCase:
		s.g.Access = "Native"
	case expiredCase:
		s.a.Outcome = vm.BootstrapCredentialExpired
	case "no isolation grant":
		s.a.Outcome = vm.BootstrapFailed
		s.g.AllowIsolate = false
	case "other issuance":
		s.g.Delivery.Version.SecretUID = "different"
	case "wrong project":
		s.g.Delivery.Create.Binding.Scope.Project = "different"
	case "unauthorized":
		s.g.AllowRemove = false
	case "zero tag":
		s.g.TagUUID = strings.Repeat("0", 32)
	case "job as tag":
		s.g.TagUUID = s.g.Delivery.Create.ID
	case "pending":
		s.a.Outcome = vm.BootstrapPending
	case "node":
		s.a.NodeUID = "other"
	case "issue":
		s.a.Delivery.Version.ResourceVersion = "new"
	case "unprotected":
		s.a.Protected = false
	case "expired":
		s.g.ValidUntil = time.Time{}
	case "unknown":
		s.g.Access = ""
	case "filtered":
		s.g.FullRead = false
	case "owner":
		s.marker += "new"
	}
}

func (s *scenario) lifecycle(t *testing.T, ch vm.CleanupChannel) {
	d := s.g.Delivery
	rec := vm.CreateRecord{Delivery: d.Version, State: vm.Claimed}
	rec.Intent.Operation = d.Create
	rec.Parameters.ImageID = d.ImageID
	rec.Parameters.NetworkID = d.NetworkID
	service := vm.BootstrapCleanup{Channel: ch, Check: func(context.Context) bool { return true }}
	step := func(want string, writes int32) {
		t.Helper()
		got := service.Reconcile(t.Context(), rec, s.g.NodeUID, false)
		if s.acceptedJob.Load() != nil {
			t.Fatal("loan released before reading original deletion job")
		}
		if got != want || s.writes.Load() != writes {
			t.Fatalf("want %s/%d, got %s/%d", want, writes, got, s.writes.Load())
		}
	}
	if s.g.Cancel || s.fault == expiredCase {
		step(vm.IsolationPending, 0)
		if s.a.isolated != 1 {
			t.Fatal("missing isolation")
		}
	}
	if s.fault == retryCase {
		step(vm.CleanupFailed, 1)
		step(vm.CleanupPending, 2)
		step(vm.CleanupFailed, 2)
		s.a.Guest = vm.CopyUnreadable
		step(vm.CleanupConfirmed, 2)
		return
	}
	if s.fault == lostCase {
		step(vm.CleanupFailed, 1)
	} else {
		step(vm.CleanupPending, 1)
	}
	step(vm.CleanupFailed, 1)
	s.a.Guest = vm.CopyUnreadable
	if s.g.Cancel || s.fault == expiredCase {
		step(vm.IsolationPending, 1)
		s.a.CredentialsInvalid = true
	}
	step(vm.CleanupConfirmed, 1)
}
