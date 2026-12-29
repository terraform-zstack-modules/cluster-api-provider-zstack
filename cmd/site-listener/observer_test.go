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

package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	kube "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/endpoint"
)

func TestObservedInventory(t *testing.T) {
	original, p := listener(t)
	scheme := runtime.NewScheme()
	if core.AddToScheme(scheme) != nil || capi.AddToScheme(scheme) != nil ||
		infra.AddToScheme(scheme) != nil {
		t.Fatal("scheme")
	}
	k := fake.NewClientBuilder().WithScheme(scheme).Build()
	f := lease.Frontend{Site: lease.Site{Platform: "Cloud", ServerVersion: "fixture", ConnectionID: "connection",
		AccountUUID: "account", Project: "project", NetworkID: "basic"}, Mode: "ExternalTCP", Host: "192.0.2.10",
		Port: 6443, ReservationID: "reserved", FrontendID: "frontend", ListenerID: "listener", Owner: "owner"}
	f.Platform = original.pin.Target.Key.Scope.Platform
	o := &observer{observerConfig: observerConfig{Control: original.pin.Control, SystemNamespace: "system",
		Namespace: "tenant", Frontend: f, LedgerUID: "leases", IPAMUID: "ipam", OwnershipUID: "proof",
		InventoryUID: "inventory",
		PolicyUID:    "policy"}, api: k}
	now := time.Now().UTC()
	r := lease.Reservation{Frontend: f, Revision: "rv", ValidUntil: now.Add(time.Hour), Exclusive: true,
		DelegateMembers: true, PassThrough: true, RoutesVerified: true, IPSAN: f.Host}
	v := lease.Observation{Frontend: f, Revision: "provider", ReservationRevision: "rv", ObservedAt: now,
		ValidUntil: now.Add(time.Hour), PublishersAbsent: true, NoOtherUsers: true}
	ctx := t.Context()
	set := func(name string, uid types.UID, key string, val any) {
		t.Helper()
		cm := &core.ConfigMap{ObjectMeta: meta.ObjectMeta{Namespace: o.SystemNamespace, Name: name, UID: uid}}
		raw, e := json.Marshal(val)
		if e != nil {
			t.Fatal(e)
		}
		if k.Get(ctx, kube.ObjectKeyFromObject(cm), cm) != nil {
			cm.Data = map[string]string{key: string(raw)}
			if k.Create(ctx, cm) != nil {
				t.Fatal(name)
			}
			return
		}
		cm.Data[key] = string(raw)
		if k.Update(ctx, cm) != nil {
			t.Fatal(name)
		}
	}
	set(lease.IPAMName, o.IPAMUID, records, map[string]lease.Reservation{f.Host: r})
	set(lease.ProviderName, o.InventoryUID, records, map[string]lease.Observation{})
	holds := map[string]lease.Lease{}
	ledger := map[string]any{"holds": holds, "revision": 1}
	set(lease.LedgerName, o.LedgerUID, records, ledger)
	set(policyName, o.PolicyUID, endpoint.ProjectionKey, []endpoint.Projection{})
	d := directory(t.TempDir())
	if os.Chmod(string(d), 0700) != nil || os.WriteFile(filepath.Join(string(d), "bootstrap.ready"),
		[]byte(o.InventoryUID), 0600) != nil {
		t.Fatal("ready")
	}
	check := func(want bool) {
		t.Helper()
		if (o.publish(ctx, d) == nil) != want {
			t.Fatalf("expected publish=%v", want)
		}
	}
	read := func() lease.Observation {
		t.Helper()
		var items map[string]lease.Observation
		if _, err := o.read(ctx, lease.ProviderName, o.InventoryUID, records, &items); err != nil {
			t.Fatal(err)
		}
		return items[f.Host]
	}
	check(false)
	provider := func(proof lease.Observation) {
		set(ownershipName, o.OwnershipUID, records, map[string]lease.Observation{f.Host: proof})
	}
	bad := v
	bad.ValidUntil = now
	provider(bad)
	check(false)
	bad = v
	bad.NoOtherUsers = false
	provider(bad)
	check(false)
	provider(v)
	check(true)
	if z := read(); !z.PublishersAbsent || z.ValidUntil.After(time.Now().Add(21*time.Second)) {
		t.Fatal(z)
	}
	l := lease.Lease{Binding: original.pin.Binding, Frontend: f, Name: "request", Namespace: o.Namespace,
		Declaration: "sha256:" + strings.Repeat("b", 64), ReservationRevision: r.Revision, BoundAt: now,
		PolicyUID: "policy", Endpoint: "endpoint", ConnectionSecret: "login"}
	req := &infra.ZStackClusterRequest{ObjectMeta: meta.ObjectMeta{Namespace: l.Namespace, Name: l.Name,
		UID: l.RequestUID, Finalizers: []string{infra.RequestFinalizer}}}
	if k.Create(ctx, req) != nil {
		t.Fatal("request")
	}
	holds[string(l.RequestUID)] = l
	set(lease.LedgerName, o.LedgerUID, records, ledger)
	row := endpoint.Projection{FreshUntil: v.ValidUntil, Binding: l.Binding, Delegation: &p.Delegation,
		Network: original.pin.Network, ClientSHA256: p.ClientSHA256}
	set(policyName, o.PolicyUID, endpoint.ProjectionKey, []endpoint.Projection{row})
	check(true)
	if z := read(); z.PublishersAbsent || z.Publisher != l.Binding {
		t.Fatal(z)
	}
	s := server{dir: d, observer: o}
	first := request(t, s, p, nil, http.StatusOK)
	if first.Snapshot.Revision == "" {
		t.Fatal("missing revision")
	}
	if k.Delete(ctx, req) != nil {
		t.Fatal("delete")
	}
	check(false)
	set(policyName, o.PolicyUID, endpoint.ProjectionKey, []endpoint.Projection{})
	o.streams.Store(1)
	check(false)
	o.streams.Store(0)
	check(true)
	if z := read(); !z.PublishersAbsent || z.Fenced != l.Binding {
		t.Fatal(z)
	}
	set(policyName, o.PolicyUID, endpoint.ProjectionKey, []endpoint.Projection{row})
	request(t, s, p, nil, http.StatusServiceUnavailable)
	check(false)
	set(policyName, o.PolicyUID, endpoint.ProjectionKey, []endpoint.Projection{})
	delete(holds, string(l.RequestUID))
	set(lease.LedgerName, o.LedgerUID, records, ledger)
	check(true)
	if z := read(); !z.PublishersAbsent || z.Fenced != (lease.Binding{}) {
		t.Fatal(z)
	}
	if os.Remove(filepath.Join(string(d), stateFile)) != nil {
		t.Fatal("state")
	}
	check(false)
}
