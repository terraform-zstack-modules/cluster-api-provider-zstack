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
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/registration"
	r "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/retirement"
	registration "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

const demo = "demo"

func sample() *frame {
	ref := approval.Target{Key: client.ObjectKey{Namespace: "tenant", Name: demo}, UID: "request"}
	return &frame{Snapshot: r.Snapshot{Target: ref, Binding: lease.Binding{RequestUID: ref.UID}, ValidUntil: time.Now().Add(time.Minute)}, h: reg.History{Target: ref, Declaration: "declared"}}
}
func TestLedgerFences(t *testing.T) {
	cm := &core.ConfigMap{ObjectMeta: meta.ObjectMeta{Namespace: "protected", Name: LedgerName, UID: "original"}}
	a := Controller{API: fake.NewClientBuilder().WithObjects(cm).Build(), CancelUID: cm.UID, Policy: client.ObjectKey{Namespace: cm.Namespace}}
	ctx := t.Context()
	first, second := sample(), sample()
	if a.journal(ctx, first) != nil || a.journal(ctx, second) != nil {
		t.Fatal("initial journal")
	}
	first.state.Nodes["op"] = progress{Approval: "window", Drained: true}
	if a.save(ctx, first) != nil || a.save(ctx, second) == nil {
		t.Fatal("lost update")
	}
	persisted := sample()
	if a.journal(ctx, persisted) != nil || !persisted.state.Nodes["op"].Drained {
		t.Fatal("missing old receipt")
	}
	persisted.Binding.ClusterUID = "replacement"
	if a.journal(ctx, persisted) == nil {
		t.Fatal("same-name replacement")
	}
	a.CancelUID = "other"
	if a.journal(ctx, sample()) == nil {
		t.Fatal("wrong source")
	}
}
func TestOriginalObjects(t *testing.T) {
	s := runtime.NewScheme()
	if capi.AddToScheme(s) != nil {
		t.Fatal("scheme")
	}
	f := sample()
	obj := &capi.Cluster{ObjectMeta: meta.ObjectMeta{Namespace: "tenant", Name: demo, UID: "one", Annotations: map[string]string{"infrastructure.cluster.x-k8s.io/delivery-request": "declared"}}}
	a := Controller{API: fake.NewClientBuilder().WithScheme(s).WithObjects(obj).Build()}
	if _, e := a.objects(t.Context(), f); e == nil {
		t.Fatal("late create accepted")
	}
	f.h.Objects = map[string]types.UID{"Cluster/demo": "two"}
	if _, e := a.objects(t.Context(), f); e == nil {
		t.Fatal("recreated cluster accepted")
	}
	f.h.Objects["Cluster/demo"] = "one"
	if a.prune(t.Context(), f) == nil {
		t.Fatal("direct cluster prune")
	}
	if link(nil, f.h, []capi.Machine{{Spec: capi.MachineSpec{ClusterName: demo}}}, nil) {
		t.Fatal("incomplete history accepted")
	}
}

func TestHistoricalCleanup(t *testing.T) {
	var f registration.CleanupFiles
	var m r.Machine
	var o original
	o.MachineInfrastructureUID = "infra"
	o.Create.ID = "op"
	a := &f.Grant
	a.NodeUID = "node"
	a.Cancel, a.FullRead = true, true
	a.Assurance.CollectionID = "collection"
	a.Ref.Delivery.Create = o.Create
	a.Ref.MachineInfrastructureUID = "infra"
	v := &f.Guest
	v.Ref, v.Assurance, v.NodeUID = a.Ref, a.Assurance, a.NodeUID
	v.Protected, v.Isolated, v.DeliveryStopped, v.CredentialsInvalid = true, true, true, true
	v.AuditID, v.ObservedAt = "verified", time.Now()
	v.PlatformChannel, v.OriginalChannel = wire.Absent, wire.Absent
	if !archived(f, o, progress{}, &m) {
		t.Fatal("exact evidence missing")
	}
	v.CredentialsInvalid = false
	if archived(f, o, progress{}, &m) {
		t.Fatal("valid credentials")
	}
	v.CredentialsInvalid = true
	o.Create.ID = "other"
	if archived(f, o, progress{}, &m) {
		t.Fatal("rebound delivery")
	}
}

func TestWorkerHookCAS(t *testing.T) {
	s := runtime.NewScheme()
	if capi.AddToScheme(s) != nil {
		t.Fatal("scheme")
	}
	m := &capi.Machine{ObjectMeta: meta.ObjectMeta{Namespace: "team", Name: "worker", UID: "uid", Finalizers: []string{capi.MachineFinalizer}, Annotations: map[string]string{"external": "keep"}}}
	api := fake.NewClientBuilder().WithScheme(s).WithObjects(m).Build()
	ctx := t.Context()
	get := func() *capi.Machine {
		v := &capi.Machine{}
		if api.Get(ctx, client.ObjectKeyFromObject(m), v) != nil || v.Annotations["external"] != "keep" {
			t.Fatal("foreign metadata changed")
		}
		return v
	}
	before := get()
	if hook(ctx, api, before, true) != nil || hook(ctx, api, before, true) == nil {
		t.Fatal("stale write")
	}
	live := get()
	if live.Annotations[identity.RetirementHook] != string(m.UID) || awaiting(live) {
		t.Fatal("unselected worker")
	}
	deleted := live.DeepCopy()
	now := meta.Now()
	deleted.DeletionTimestamp = &now
	if awaiting(deleted) {
		t.Fatal("not drained")
	}
	deleted.Status.Conditions = []meta.Condition{{Type: capi.MachineDeletingCondition, Status: meta.ConditionTrue, Reason: capi.MachineDeletingWaitingForPreTerminateHookReason}}
	if !awaiting(deleted) {
		t.Fatal("missing drained worker")
	}
	deleted.Annotations[capi.ExcludeNodeDrainingAnnotation] = "true"
	if awaiting(deleted) {
		t.Fatal("bypassed drain")
	}
	stale := live.DeepCopy()
	stale.UID = "replacement"
	if hook(ctx, api, stale, false) == nil {
		t.Fatal("replacement patch")
	}
	if hook(ctx, api, live, false) != nil || get().Annotations[identity.RetirementHook] != "" {
		t.Fatal("hook not released")
	}
	cp := get()
	cp.Labels = map[string]string{capi.MachineControlPlaneLabel: ""}
	if hook(ctx, api, cp, true) == nil {
		t.Fatal("control plane hooked")
	}
}

func TestPreparedCancellation(t *testing.T) {
	var z infra.ZStackMachine
	rec := vm.CreateRecord{State: vm.Prepared}
	if !unsubmitted(&z, rec) {
		t.Fatal("prepared phase")
	}
	rec.State = vm.Claimed
	if unsubmitted(&z, rec) {
		t.Fatal("lost create reply")
	}
	rec.State = vm.Prepared
	z.Status.VMUUID = "unexpected"
	if unsubmitted(&z, rec) {
		t.Fatal("late VM")
	}
}

func TestCancellationClaimCAS(t *testing.T) {
	ctx := t.Context()
	scheme := runtime.NewScheme()
	if err := infra.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	rec := vm.CreateRecord{State: vm.Claimed, Delivery: vm.DeliveryVersion{SecretUID: "bootstrap", ResourceVersion: "42", Channel: vm.UserData}}
	rec.Intent.Operation.ID = "operation"
	raw, err := vm.EncodeCreateRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	z := &infra.ZStackMachine{ObjectMeta: meta.ObjectMeta{Namespace: demo, Name: "worker", UID: "worker-infrastructure", Finalizers: []string{infra.MachineFinalizer}, Annotations: map[string]string{infra.CreateJournalAnnotation: raw, infra.InstanceBindingAnnotation: "binding"}}}
	a := Controller{API: fake.NewClientBuilder().WithScheme(scheme).WithObjects(z).Build()}
	read := func() *infra.ZStackMachine {
		current := &infra.ZStackMachine{}
		if err := a.API.Get(ctx, client.ObjectKeyFromObject(z), current); err != nil {
			t.Fatal(err)
		}
		return current
	}
	var o original
	o.Create = rec.Intent.Operation
	o.z = read()
	if unsubmitted(o.z, rec) || !sealCandidate(o.z, rec) {
		t.Fatal("claim classification")
	}
	late := read()
	late.Labels = map[string]string{"concurrent": "writer"}
	if a.API.Update(ctx, late) != nil || a.rejectCreate(ctx, o) == nil {
		t.Fatal("lost concurrent write")
	}
	o.z = read()
	if a.rejectCreate(ctx, o) != nil {
		t.Fatal("sealed claim")
	}
	saved := read()
	after, err := vm.ReadCreateRecord(saved)
	if err != nil || after.State != vm.Rejected || after.Intent != rec.Intent || after.Delivery != (vm.DeliveryVersion{}) || unsubmitted(saved, after) || !sealCandidate(saved, after) {
		t.Fatal("rejection still requires gateway proof")
	}
	rec.Delivery = vm.DeliveryVersion{}
	if sealCandidate(saved, rec) {
		t.Fatal("legacy claim")
	}
	for _, phase := range []string{"Polling", "Verifying", "Confirmed", "Blocked", "Rejected", "Uncertain"} {
		saved.Status.Operation = &infra.OperationReceipt{ID: rec.Intent.Operation.ID, Type: "Create", Phase: phase}
		if sealCandidate(saved, after) != (phase == "Blocked" || phase == "Rejected" || phase == "Uncertain") {
			t.Fatalf("unexpected classification %s", phase)
		}
		saved.Status.Operation.TaskID = "late"
		if sealCandidate(saved, after) {
			t.Fatal("late task")
		}
	}
}
