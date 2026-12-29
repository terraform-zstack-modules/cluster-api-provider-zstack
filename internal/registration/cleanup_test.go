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

package registration

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	wire "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

const approvedNode = "node"

func (f *fixture) manager(t *testing.T) context.Context {
	t.Helper()
	ctx, err := f.CheckManagerMachine(t.Context(), &f.owner, &f.infra, &f.machine, &f.vm)
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

func TestCleanupSelection(t *testing.T) {
	f := newFixture(t)
	f.write(t)
	if f.CleanupFor(nil)(f.manager(t)) != nil {
		t.Fatal("legacy cleanup changed")
	}
	if f.CleanupFor(nil)(t.Context()) == nil {
		t.Fatal("unscoped caller bypassed removal")
	}
	f = externalFixture(t, c.ZSvirt)
	f.writeExternal(t)
	if _, err := f.CheckManagerMachine(t.Context(), &f.owner, &f.infra, &f.machine, &f.vm); err == nil {
		t.Fatal("collector not mounted")
	}
}

func save(t *testing.T, file string, value any) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil || os.WriteFile(file+".tmp", data, 0400) != nil || os.Rename(file+".tmp", file) != nil {
		t.Fatal("could not publish protected evidence")
	}
}

func (f *fixture) publish(t *testing.T, p proof) {
	t.Helper()
	base := filepath.Join(f.CleanupDir, p.Grant.Ref.Delivery.Create.Binding.VMUUID)
	save(t, base+".grant.json", p.Grant)
	save(t, base+".guest.json", p.Guest)
}

func (f *fixture) makeProof(op c.Operation) proof {
	d := vm.Delivery{Create: op, Version: vm.DeliveryVersion{SecretUID: "secret", ResourceVersion: "first", Channel: vm.UserData}, ImageID: f.g.ImageID, NetworkID: f.g.NetworkID}
	ref := reference{Delivery: d, MachineInfrastructureUID: f.vm.UID, Account: f.g.AccountUUID, TagUUID: strings.Repeat("a", 32), Access: f.g.Evidence.Access, Method: f.g.Evidence.CleanupMethod}
	now := time.Now().UTC()
	return proof{Grant: approval{Ref: ref, NodeUID: approvedNode, AllowRemove: true, FullRead: true, ValidUntil: f.g.ValidUntil},
		Guest: observation{Ref: ref, NodeUID: approvedNode, ObservedAt: now, ValidUntil: now.Add(time.Minute), Outcome: "Consumed", OriginalChannel: wire.Present, Protected: true}}
}

func TestCollectorFences(t *testing.T) {
	f := externalFixture(t, c.Cloud)
	f.vm.UID = "infra-uid"
	f.machine.UID = "machine"
	f.CleanupDir = t.TempDir()
	f.writeExternal(t)
	ctx := f.manager(t)
	op := c.Operation{Action: c.Create, ID: strings.Repeat("1", 32), Binding: c.Binding{Scope: f.g.scope(), ClusterUID: f.g.ClusterUID, MachineUID: string(f.machine.UID), VMUUID: strings.Repeat("3", 32)}}
	p := f.makeProof(op)
	d := p.Grant.Ref.Delivery
	f.publish(t, p)
	if v, err := f.proof(ctx, d); err != nil || v != p {
		t.Fatal("matching proof rejected")
	}
	for name, change := range map[string]func(*proof){
		"secret":                      func(p *proof) { p.Guest.Ref.Delivery.Version.ResourceVersion = "second" },
		"infrastructure substitution": func(p *proof) { p.Guest.Ref.MachineInfrastructureUID = "another" },
		"different tag":               func(p *proof) { p.Guest.Ref.TagUUID = strings.Repeat("f", 32) },
		"no authority":                func(p *proof) { p.Grant.FullRead = false },
		"wrong account":               func(p *proof) { p.Grant.Ref.Account = f.g.NetworkID },
		"wrong node":                  func(p *proof) { p.Grant.NodeUID = "different" },
		"stale":                       func(p *proof) { p.Guest.ValidUntil = p.Guest.ObservedAt },
		"future":                      func(p *proof) { p.Guest.ObservedAt = p.Guest.ValidUntil },
		"unbounded":                   func(p *proof) { p.Guest.ValidUntil = p.Guest.ValidUntil.Add(time.Hour) },
		"forged cancel":               func(p *proof) { p.Grant.Cancel = true },
		"maintenance denied":          func(p *proof) { p.Guest.OriginalChannel = wire.Absent; p.Guest.StopStartVerified = true },
	} {
		q := p
		change(&q)
		f.publish(t, q)
		if _, err := f.proof(ctx, d); err == nil {
			t.Error(name)
		}
	}
	f.publish(t, p)
	if os.Chmod(filepath.Join(f.CleanupDir, op.Binding.VMUUID+".guest.json"), 0600) != nil {
		t.Fatal("chmod")
	}
	if _, err := f.proof(ctx, d); err == nil {
		t.Fatal("writable proof")
	}
}

type removalStub struct {
	p       proof
	removed atomic.Bool
	calls   atomic.Int32
}

func (s *removalStub) serve(w http.ResponseWriter, r *http.Request) {
	d := s.p.Grant.Ref.Delivery
	b := d.Create.Binding
	id := b.VMUUID
	switch r.Method + " " + strings.TrimPrefix(r.URL.Path, "/zstack/v1/") {
	case "GET vm-instances":
		_, _ = fmt.Fprintf(w, `{"inventories":[{"uuid":%q,"imageUuid":%q,"state":"Running","vmNics":[{"vmInstanceUuid":%q,"l3NetworkUuid":%q}]}],"total":1}`, id, d.ImageID, id, d.NetworkID)
	case "GET accounts/resources/refs":
		_, _ = fmt.Fprintf(w, `{"inventories":[{"resourceUuid":%q,"accountUuid":%q,"resourceType":"VmInstanceVO"}],"total":1}`, id, s.p.Grant.Ref.Account)
	case "GET user-tags":
		_, _ = fmt.Fprintf(w, `{"inventories":[{"resourceUuid":%q,"resourceType":"VmInstanceVO","tag":%q}],"total":1}`, id, "capz-owner::"+b.ClusterUID+"::"+b.MachineUID)
	case "GET system-tags":
		if s.removed.Load() {
			_, _ = fmt.Fprint(w, `{"inventories":[],"total":0}`)
			return
		}
		_, _ = fmt.Fprintf(w, `{"inventories":[{"uuid":%q,"resourceUuid":%q,"resourceType":"VmInstanceVO","type":"System","inherent":false,"tag":"userdata::synthetic"}],"total":1}`, s.p.Grant.Ref.TagUUID, id)
	case "DELETE tags/" + s.p.Grant.Ref.TagUUID:
		s.calls.Add(1)
		s.removed.Store(true)
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusForbidden)
	}
}

func (f *fixture) setupBinding(t *testing.T, srv *httptest.Server) (context.Context, c.Operation) {
	t.Helper()
	f.g.Endpoint = srv.URL
	f.writeExternal(t)
	f.CleanupDir = t.TempDir()
	f.machine.Name = "worker"
	f.machine.UID = "machine"
	f.vm.UID = "vm-infra"
	f.vm.Annotations = map[string]string{infrav1.NodeUIDAnnotation: approvedNode}
	f.owner.Spec.InfrastructureRef.Kind = "ZStackCluster"
	f.owner.Spec.InfrastructureRef.APIGroup = infrav1.GroupVersion.Group
	f.machine.Spec.InfrastructureRef.Kind = "ZStackMachine"
	f.machine.Spec.InfrastructureRef.APIGroup = infrav1.GroupVersion.Group
	f.infra.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(&f.owner, clusterv1.GroupVersion.WithKind("Cluster"))}
	f.vm.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(&f.machine, clusterv1.GroupVersion.WithKind("Machine"))}
	binding := cluster.Binding{Key: f.g.key(), Endpoint: f.g.endpoint(), Policy: f.g.Policy, ExternalID: f.g.pin()}
	raw, err := binding.Encode()
	if err != nil {
		t.Fatal(err)
	}
	f.infra.Annotations = map[string]string{infrav1.ClusterBindingAnnotation: raw}
	scheme := runtime.NewScheme()
	if clusterv1.AddToScheme(scheme) != nil || infrav1.AddToScheme(scheme) != nil || corev1.AddToScheme(scheme) != nil {
		t.Fatal("scheme")
	}
	ca, login := f.secrets(srv)
	api := fake.NewClientBuilder().WithScheme(scheme).WithObjects(&f.owner, &f.infra, &f.machine, &f.vm, ca, login).Build()
	f.Reader = api
	ctx := f.manager(t)
	store := identity.BindingStore{Reader: api, Writer: api, Authorize: f.Authorize}
	op, err := store.Ensure(ctx, ctx.Value(machineKey{}).(machineClaim).Target)
	if err != nil {
		t.Fatal(err)
	}
	return ctx, op
}

func TestRegisteredCleanup(t *testing.T) {
	for _, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
		t.Run(string(platform), func(t *testing.T) {
			f := externalFixture(t, platform)
			remove := &removalStub{}
			stub := platformStub{g: f.g, cleanup: remove.serve}
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { stub.handler(t, w, r) }))
			defer srv.Close()
			ctx, op := f.setupBinding(t, srv)
			p := f.makeProof(op)
			remove.p = p
			f.publish(t, p)
			pool, err := f.Sessions()
			if err != nil {
				t.Fatal(err)
			}
			service := vm.BootstrapCleanup{Channel: f.CleanupFor(pool)(ctx), Check: func(context.Context) bool { return true }}
			rec := vm.CreateRecord{State: vm.Claimed, Delivery: p.Grant.Ref.Delivery.Version, Parameters: f.vm.Spec.MachineParameters}
			rec.Intent.Operation = op
			step := func(want string) {
				t.Helper()
				if got := service.Reconcile(ctx, rec, p.Grant.NodeUID, false); got != want {
					t.Fatalf("want %s got %s", want, got)
				}
			}
			p.Guest.NodeUID = "other-node"
			p.Grant.NodeUID = p.Guest.NodeUID
			f.publish(t, p)
			step(vm.CleanupUnverified)
			if remove.removed.Load() {
				t.Fatal("node substitution authorized removal")
			}
			p.Guest.NodeUID = approvedNode
			p.Grant.NodeUID = p.Guest.NodeUID
			f.publish(t, p)
			step(vm.CleanupPending)
			if !remove.removed.Load() {
				t.Fatal("missing targeted removal")
			}
			step(vm.CleanupFailed)
			p.Guest.OriginalChannel = wire.Absent
			f.publish(t, p)
			step(vm.CleanupUnverified)
			p.Grant.MaintenanceApproved = true
			p.Guest.StopStartVerified = true
			f.publish(t, p)
			step(vm.CleanupConfirmed)
			if err = pool.Close(ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestManagedReadbackNeedsFreshPair(t *testing.T) {
	for _, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
		t.Run(string(platform), func(t *testing.T) {
			f := externalFixture(t, platform)
			remove := &removalStub{}
			stub := platformStub{g: f.g, cleanup: remove.serve}
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { stub.handler(t, w, r) }))
			t.Cleanup(srv.Close)
			ctx, op := f.setupBinding(t, srv)
			p := f.makeProof(op)
			remove.p = p
			p.Grant.Assurance = CleanupAssurance{Mode: "RegisteredNode", CollectionID: strings.Repeat("a", 32), BootID: "11111111-2222-3333-4444-555555555555", Revision: "r1"}
			p.Guest.Assurance = p.Grant.Assurance
			p.Guest.AuditID = strings.Repeat("b", 32)
			p.Guest.PlatformChannel = wire.Present
			p.Guest.OriginalChannel = wire.Absent
			p.Grant.MaintenanceApproved = true
			p.Guest.StopStartVerified = true
			f.publish(t, p)
			d := p.Grant.Ref.Delivery
			if _, err := f.proof(ctx, d); err == nil {
				t.Fatal("projected file trusted without active authority")
			}
			active := p
			ctx = WithCleanupCheck(ctx, func(_ context.Context, seen CleanupFiles) bool { return seen == active })
			pool, err := f.Sessions()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
				defer cancel()
				if err := pool.Close(cleanup); err != nil {
					t.Error(err)
				}
			})
			service := vm.BootstrapCleanup{Channel: f.CleanupFor(pool)(ctx), Check: func(context.Context) bool { return true }}
			rec := vm.CreateRecord{State: vm.Claimed, Delivery: d.Version, Parameters: f.vm.Spec.MachineParameters}
			rec.Intent.Operation = op
			step := func(want string) {
				t.Helper()
				if got := service.Reconcile(ctx, rec, p.Grant.NodeUID, false); got != want {
					t.Fatalf("want %s, got %s", want, got)
				}
			}
			step(vm.CleanupPending)
			step(vm.CleanupUnverified)
			if remove.calls.Load() != 1 {
				t.Fatal("repeated deletion")
			}
			active.Guest.PlatformChannel = wire.Absent
			active.Grant.Assurance.CollectionID = strings.Repeat("c", 32)
			active.Guest.Assurance = active.Grant.Assurance
			active.Guest.AuditID = strings.Repeat("d", 32)
			step(vm.CleanupUnverified)
			f.publish(t, active)
			step(vm.CleanupConfirmed)
			active.Guest.Assurance.Mode = "HostWitness"
			f.publish(t, active)
			step(vm.CleanupUnverified)
			if remove.calls.Load() != 1 {
				t.Fatal("repeated deletion on replay")
			}
		})
	}
}
