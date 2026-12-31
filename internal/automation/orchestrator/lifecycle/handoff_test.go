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

package lifecycle

import (
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/guest"
	r "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/retirement"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

func handoffFixture(scale bool) (Controller, *frame, proof) {
	cm := &core.ConfigMap{ObjectMeta: meta.ObjectMeta{Name: LedgerName, Namespace: "protected", UID: "journal"}}
	a := Controller{API: fake.NewClientBuilder().WithObjects(cm).Build(), Policy: client.ObjectKey{Namespace: cm.Namespace}, CancelUID: cm.UID, EvidenceUID: "origins", Guest: &guest.Controller{CleanupUID: "receipts", GuestEvidenceUID: "approval"}}
	f := sample()
	var o original
	o.Create.ID = "operation"
	o.MachineInfrastructureUID = "machine"
	o.Create.Binding.VMUUID = "vm"
	o.TagUUID, o.RootUUID, o.TaskID, o.Site.AccountUUID = "tag", "root", "task", "account"
	if scale {
		o.PoolUID = "pool"
	}
	var pair reg.CleanupFiles
	g, v := &pair.Grant, &pair.Guest
	g.NodeUID = "node"
	g.Ref.MachineInfrastructureUID = "machine"
	g.Ref.Delivery.Create = o.Create
	g.Ref.Delivery.Version = vm.DeliveryVersion{SecretUID: "secret", ResourceVersion: "42", Channel: vm.UserData}
	g.Ref.Account, g.Ref.TagUUID = o.Site.AccountUUID, o.TagUUID
	g.Assurance.CollectionID, g.Assurance.BootID, g.Assurance.Revision = "ticket", "boot", "revision"
	g.FullRead, g.AllowIsolate, g.Cancel, g.MaintenanceApproved = true, true, true, true
	g.ValidUntil = time.Now().UTC().Add(time.Hour)
	v.Assurance, v.Ref, v.NodeUID = g.Assurance, g.Ref, g.NodeUID
	v.AuditID, v.ObservedAt, v.ValidUntil = "audit", time.Now().UTC(), time.Now().UTC().Add(time.Minute)
	v.PlatformChannel, v.OriginalChannel, v.Outcome = wire.Absent, wire.Absent, wire.Consumed
	v.Protected, v.DeliveryStopped, v.IsolationAccepted, v.Isolated, v.CredentialsInvalid, v.StopStartVerified = true, true, true, true, true, true
	n := progress{Drained: true, Detached: true, System: "system", Approval: "approval"}
	s := &n.Target.Subject
	s.NodeUID, s.MachineInfrastructureUID, s.Account, s.BootID, s.TagUUID, s.Delivery = g.NodeUID, g.Ref.MachineInfrastructureUID, g.Ref.Account, g.Assurance.BootID, g.Ref.TagUUID, g.Ref.Delivery
	f.state.Nodes = map[string]progress{o.Create.ID: n}
	return a, f, proof{o: o, pair: &pair, scale: scale}
}

func TestHandoffAtomicRestart(t *testing.T) {
	ctx := t.Context()
	for _, scale := range []bool{false, true} {
		a, initial, p := handoffFixture(scale)
		read := func() *frame {
			f := sample()
			if err := a.journal(ctx, f); err != nil {
				t.Fatal(err)
			}
			return f
		}
		f := read()
		f.state.Nodes = initial.state.Nodes
		if err := a.save(ctx, f); err != nil {
			t.Fatal(err)
		}
		f, stale := read(), read()
		if a.seal(ctx, f, []proof{p, {}}) == nil || len(read().state.Handoffs) != 0 {
			t.Fatal("partial handoff persisted")
		}
		if err := a.seal(ctx, f, []proof{p}); err != nil {
			t.Fatal(err)
		}
		if a.seal(ctx, stale, []proof{p}) == nil {
			t.Fatal("conflicting cancellation CAS accepted")
		}
		latest := read()
		if !a.sealed(latest, p) || a.seal(ctx, latest, []proof{p}) != nil || read().cm.ResourceVersion != latest.cm.ResourceVersion {
			t.Fatal("non-idempotent recovery")
		}
		for _, mutate := range []func(*proof){
			func(q *proof) { q.scale = !q.scale },
			func(q *proof) { q.o.RootUUID = "new" },
			func(q *proof) { q.o.TagDigest[0]++ },
			func(q *proof) { q.o.PoolUID = "another-pool" },
			func(q *proof) { q.o.TaskID = "another-task" },
			func(q *proof) { q.pair.Guest.CredentialsInvalid = false },
			func(q *proof) { q.pair.Guest.Isolated = false },
			func(q *proof) { q.pair.Guest.AuditID = "another-audit" },
			func(q *proof) { q.pair.Guest.PlatformChannel = wire.Present },
			func(q *proof) { q.pair.Guest.DeliveryStopped = false },
			func(q *proof) { q.pair.Guest.ValidUntil = time.Now().UTC().Add(time.Hour) },
		} {
			q := p
			copyPair := *p.pair
			q.pair = &copyPair
			mutate(&q)
			if a.sealed(latest, q) {
				t.Fatal("changed origin or report reused")
			}
		}
		for _, mutate := range []func(*progress){
			func(n *progress) { n.Target.Subject.BootID = "another-boot" },
			func(n *progress) { n.System = "another-system" },
			func(n *progress) { n.Approval = "changed" },
			func(n *progress) { n.Target.Subject.Delivery.Version.SecretUID = "new" },
			func(n *progress) { n.Detached = false },
		} {
			changed := read()
			n := changed.state.Nodes[p.o.Create.ID]
			mutate(&n)
			changed.state.Nodes[p.o.Create.ID] = n
			if a.sealed(changed, p) {
				t.Fatal("changed cancellation context reused")
			}
		}
	}
}

func TestHandoffExpiryIsNotAnAuthorization(t *testing.T) {
	a, f, p := handoffFixture(false)
	then := time.Now().UTC().Add(-5 * time.Minute)
	p.pair.Guest.ObservedAt = then.Add(-time.Second)
	p.pair.Guest.ValidUntil = then.Add(time.Minute)
	if r.HandoffReady(p.pair, f.ValidUntil) || a.seal(t.Context(), f, []proof{p}) == nil {
		t.Fatal("expired collection sealed")
	}
	f.state.Handoffs = map[string]handoff{p.o.Create.ID: {At: then, Digest: a.fingerprint(f, p, then)}}
	if !a.sealed(f, p) {
		t.Fatal("lost completed, originally fresh check")
	}
	if a.ConfirmHandoff(t.Context(), nil, vm.CreateRecord{}) || a.RecheckHandoff(t.Context(), nil, vm.CreateRecord{}, p.o.RootUUID) {
		t.Fatal("historical receipt alone allowed deletion")
	}
}
