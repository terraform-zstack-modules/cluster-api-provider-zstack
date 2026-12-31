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

package site

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	mt "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/maintenance"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/controller"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

func receiptFixture(base int, now time.Time) (*infra.ZStackMachine, cluster.MemberStatus, mt.Record) {
	id := func(n int) string { return fmt.Sprintf("%032x", base+n) }
	guid := func(n int) string { return fmt.Sprintf("19911111-1111-4111-8111-%012x", base+n) }
	z := &infra.ZStackMachine{}
	z.Namespace, z.Name, z.UID = "team", guid(2), types.UID(guid(3))
	z.Generation, z.ResourceVersion = 1, "17"
	z.Annotations = map[string]string{infra.NodeUIDAnnotation: guid(4)}
	z.Status.VMUUID = id(5)
	m := cluster.MemberStatus{NodeUID: types.UID(guid(4)), MachineUID: types.UID(guid(6))}
	j := mt.Record{Phase: mt.Complete, BeforeAudit: id(7), AfterAudit: id(8), NewBootID: guid(9)}
	j.Opens, j.Closes = now.Add(-time.Minute), now.Add(time.Hour)
	j.StopClaimed, j.Stopped, j.StartClaimed = now.Add(-3*time.Second), now.Add(-2*time.Second), now.Add(-time.Second)
	j.Running, j.Verified = now, now.Add(2*time.Second)
	j.ApprovalID, j.StopID, j.StartID = id(10), id(11), id(12)
	j.RequestUID, j.InfrastructureUID = guid(13), guid(14)
	j.Original.Infrastructure = client.ObjectKeyFromObject(z)
	s := &j.Original.Subject
	s.MachineInfrastructureUID, s.NodeUID, s.BootID, s.TagUUID = z.UID, m.NodeUID, guid(15), id(16)
	scope := c.Scope{Platform: c.Cloud, ConnectionID: guid(17), Namespace: z.Namespace, Project: "project"}
	b := c.Binding{Scope: scope, ClusterUID: guid(18), MachineUID: string(m.MachineUID), VMUUID: z.Status.VMUUID}
	s.Delivery.Create = c.Operation{Binding: b, ID: id(19), Action: c.Create}
	s.Delivery.Version = vm.DeliveryVersion{SecretUID: "secret", ResourceVersion: "7", Channel: vm.UserData}
	z.Status.Conditions = []metav1.Condition{{Type: controller.BootstrapCleanupComplete, Status: metav1.ConditionTrue, Reason: vm.CleanupConfirmed,
		Message: controller.CleanupReceipt(z.UID, m.NodeUID, j.AfterAudit), ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now.Add(time.Second))}}
	return z, m, j
}

func expireCleanup(z *infra.ZStackMachine, at time.Time) {
	z.ResourceVersion = "18"
	cond := &z.Status.Conditions[0]
	cond.Status, cond.Reason, cond.Message, cond.LastTransitionTime = metav1.ConditionUnknown, vm.CleanupUnverified, "", metav1.NewTime(at)
}

func TestReceiptsAcrossMachines(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	var w receiptWatch
	z, m, j := receiptFixture(0, now)
	if w.record(watch.Added, z, j.Verified) != nil {
		t.Fatal("observe first")
	}
	first, err := w.confirm(m, z, j, j.Verified)
	if err != nil {
		t.Fatal(err)
	}
	expireCleanup(z, now.Add(time.Minute))
	if w.record(watch.Modified, z, now.Add(time.Minute)) != nil {
		t.Fatal("transition")
	}
	if _, err = w.confirm(m, z, j, now.Add(90*time.Second)); err != errReceiptPending {
		t.Fatal("premature acceptance")
	}
	later := now.Add(4 * time.Minute)
	other, n, k := receiptFixture(100, later)
	if w.record(watch.Added, other, k.Verified) != nil {
		t.Fatal("observe second")
	}
	if _, err = w.confirm(n, other, k, k.Verified); err != nil {
		t.Fatal(err)
	}
	expired, err := w.confirm(m, z, j, k.Verified)
	if err != nil || expired.Receipt != first.Receipt || expired.Version != first.Version || !expired.Observed.Equal(first.Observed) || expired.LiveVersion == first.Version {
		t.Fatal("first receipt changed")
	}
}

func TestReceiptWaitsForWatch(t *testing.T) {
	start := time.Now().UTC().Truncate(time.Second)
	z, m, j := receiptFixture(0, start)
	var w receiptWatch
	if _, err := w.confirm(m, z, j, j.Verified); err != ErrObservation {
		t.Fatal("missing Added event")
	}
	initial := z.DeepCopy()
	initial.Status.Conditions = nil
	if w.record(watch.Added, initial, start) != nil {
		t.Fatal("initial observation")
	}
	if _, err := w.confirm(m, z, j, j.Verified); err != ErrObservation {
		t.Fatal("same version without a watch receipt")
	}
	z.ResourceVersion = "20"
	if _, err := w.confirm(m, z, j, j.Verified); err != errReceiptPending {
		t.Fatal("List reached first receipt before watch", err)
	}
	conflict := z.DeepCopy()
	conflict.Status.Conditions[0].Message = "different receipt"
	if _, err := w.confirm(m, conflict, j, j.Verified); err != ErrObservation {
		t.Fatal("mismatched List receipt")
	}
	if w.record(watch.Modified, z, j.Verified) != nil {
		t.Fatal("missing event after resume")
	}
	got, err := w.confirm(m, z, j, j.Verified.Add(time.Second))
	if err != nil || got.Version != z.ResourceVersion || got.Observed != j.Verified {
		t.Fatal("did not preserve the watch observation time")
	}
}

func TestRejectReceiptGaps(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	const missing = "no signed watch event"
	for _, scenario := range []string{"receipt gap", missing, "wrong digest", "other vm", "other node", "generation", "wrong signer", "receipt stale", "receipt recreated", "receipt deleted", "reason", "receipt failed", "receipt unknown", "receipt early", "receipt duplicate"} {
		t.Run(scenario, func(t *testing.T) {
			z, m, j := receiptFixture(0, now)
			var w receiptWatch
			if scenario != missing && w.record(watch.Added, z, j.Verified) != nil {
				t.Fatal("initial event")
			}
			later := now.Add(4 * time.Minute)
			kind := watch.Modified
			switch scenario {
			case "receipt gap":
				w.fail()
			case missing:
				kind = watch.Added
				expireCleanup(z, later)
			case "wrong digest":
				j.AfterAudit = j.StartID
			case "other vm":
				z.Status.VMUUID = j.StartID
			case "other node":
				z.Annotations[infra.NodeUIDAnnotation] = "different"
			case "generation":
				z.Generation++
				z.Status.Conditions[0].ObservedGeneration++
			case "wrong signer":
				z.Status.Conditions[0].Message = "forged"
			case "receipt stale":
				j.Verified = now
			case "receipt recreated":
				z.UID = "different"
				kind = watch.Added
			case "receipt deleted":
				kind = watch.Deleted
			case "reason":
				z.Status.Conditions[0].Reason = vm.CleanupPending
			case "receipt failed":
				z.Status.Conditions[0].Status = metav1.ConditionFalse
				z.Status.Conditions[0].Reason = vm.CleanupFailed
			case "receipt unknown":
				expireCleanup(z, later)
				z.Status.Conditions[0].Reason = vm.CleanupUnavailable
			case "receipt early":
				expireCleanup(z, now.Add(time.Second))
			case "receipt duplicate":
				z.Status.Conditions = append(z.Status.Conditions, z.Status.Conditions[0])
			}
			if w.record(kind, z, later) == nil {
				if _, err := w.confirm(m, z, j, later); err == nil || err == errReceiptPending {
					t.Fatal("accepted missing or conflicting receipt")
				}
			}
		})
	}
}

type receiptReader struct {
	latest
	machine *infra.ZStackMachine
}

func (l *receiptReader) List(_ context.Context, list client.ObjectList, _ ...client.ListOption) error {
	list.(*infra.ZStackMachineList).Items = []infra.ZStackMachine{*l.machine}
	return nil
}

func TestMaintenanceReceiptProjection(t *testing.T) {
	start := time.Now().UTC().Truncate(time.Second).Add(-5 * time.Minute)
	z, m, j := receiptFixture(0, start)
	raw, err := json.Marshal(j)
	if err != nil {
		t.Fatal(err)
	}
	cm := core.ConfigMap{ObjectMeta: metav1.ObjectMeta{UID: "journal", Name: mt.LedgerName, Namespace: "receipt-system"}, Data: map[string]string{z.Status.VMUUID: string(raw)}}
	r := observationRun{observer: observerDirs(t), api: &receiptReader{latest: latest{cm: cm}, machine: z}, maintenanceKey: client.ObjectKeyFromObject(&cm), maintenanceUID: string(cm.UID), boot: Boot{Attempt: sampleID}}
	r.probes = []workloadSample{{View: cluster.WorkloadReport{Members: []cluster.MemberStatus{m}}}}
	s := Milestone{Key: client.ObjectKeyFromObject(z), Request: types.UID(j.RequestUID), Infrastructure: j.InfrastructureUID, Cluster: j.Original.Subject.Delivery.Create.Binding.ClusterUID, Generation: 1}
	if r.maintenance(t.Context(), s) == nil {
		t.Fatal("accepted a list without its watch")
	}
	if r.cleanup.record(watch.Added, z, j.Verified) != nil {
		t.Fatal("missing first receipt")
	}
	if err := r.maintenance(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	s.Generation++
	expireCleanup(z, start.Add(3*time.Minute))
	if r.cleanup.record(watch.Modified, z, time.Now().UTC()) != nil {
		t.Fatal("expiry")
	}
	if err := r.maintenance(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	var initial CleanupRead
	for i := 1; i <= 2; i++ {
		b, err := read(r.source, fmt.Sprintf("%s.%d.receipts.json", sampleID, i))
		var rows []CleanupRead
		if err != nil || !decodeSource(b, &rows) || len(rows) != 1 || bytes.Contains(b, []byte(j.AfterAudit)) {
			t.Fatal("missing or unredacted evidence")
		}
		x := rows[0]
		if i == 1 {
			initial = x
			continue
		}
		if x.Observed != initial.Observed || x.Version != initial.Version || x.Receipt != initial.Receipt || x.LiveStatus != string(metav1.ConditionUnknown) {
			t.Fatal("receipt overwritten")
		}
	}
}

func TestSupersededBeforeMaintenance(t *testing.T) {
	const renewed = "renewed"
	// First receipt 03:14:03, expiry 03:14:51, fresh receipt 03:17:57,
	// maintenance verified 03:19:22. Only the second signature can match.
	first := time.Date(2026, 12, 31, 3, 14, 3, 0, time.UTC)
	expired := first.Add(48 * time.Second)
	fresh := first.Add(234 * time.Second)
	verified := first.Add(319 * time.Second)
	for _, scenario := range []string{renewed, "wrong audit", "no expiry", "time overlap", "after acceptance", "old signature", "late signature"} {
		t.Run(scenario, func(t *testing.T) {
			z, m, j := receiptFixture(0, first.Add(-time.Second))
			var w receiptWatch
			if w.record(watch.Added, z, first) != nil {
				t.Fatal("initial receipt")
			}
			if scenario == "after acceptance" {
				if _, err := w.confirm(m, z, j, j.Verified); err != nil {
					t.Fatal(err)
				}
			}
			old := z.Status.Conditions[0].Message
			if scenario != "no expiry" {
				expireCleanup(z, expired)
				if w.record(watch.Modified, z, expired) != nil {
					t.Fatal("old evidence expiry")
				}
			}
			next := fresh
			if scenario == "time overlap" {
				next = expired
			}
			if scenario == "late signature" {
				next = verified.Add(time.Second)
			}
			z.ResourceVersion = "19"
			cond := &z.Status.Conditions[0]
			cond.Status, cond.Reason, cond.LastTransitionTime = metav1.ConditionTrue, vm.CleanupConfirmed, metav1.NewTime(next)
			j.Verified = verified
			if scenario != "old signature" {
				j.AfterAudit = fmt.Sprintf("%032x", 77)
			}
			cond.Message = controller.CleanupReceipt(z.UID, m.NodeUID, j.AfterAudit)
			if scenario == "wrong audit" {
				j.AfterAudit = fmt.Sprintf("%032x", 8)
			}
			if scenario == renewed {
				if _, err := w.confirm(m, z, j, verified); err != errReceiptPending {
					t.Fatal("List reached renewed receipt before watch", err)
				}
			}
			err := w.record(watch.Modified, z, next)
			var r CleanupRead
			if err == nil {
				r, err = w.confirm(m, z, j, verified.Add(time.Minute))
			}
			if scenario != renewed {
				if err == nil || err == errReceiptPending {
					t.Fatal("unsafe replacement")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			history := w.prior(r)
			if r.Receipt == old || r.Version != "19" || len(history) != 1 || history[0].Receipt != old || !history[0].LiveTransition.Equal(expired) || !history[0].Verified.IsZero() {
				t.Fatal("mixed receipts")
			}
		})
	}
}
