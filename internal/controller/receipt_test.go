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

package controller

import (
	"context"
	"strings"
	"testing"
	"time"

	meta "k8s.io/apimachinery/pkg/apis/meta/v1"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
)

func TestCleanupReceipt(t *testing.T) {
	var pair registration.CleanupFiles
	pair.Guest.Ref.MachineInfrastructureUID = "infra"
	pair.Guest.NodeUID = "node"
	pair.Guest.AuditID = "never-report-a-raw-id"
	ctx, confirm := TrackCleanup(t.Context(), "infra", func(context.Context, registration.CleanupFiles) bool { return true })
	if cleanupDigest(ctx) != "" || !confirm(ctx, pair) || !confirm(ctx, pair) {
		t.Fatal("missing confirmation")
	}
	got := cleanupDigest(ctx)
	if got == "" || strings.Contains(got, pair.Guest.AuditID) || got != CleanupReceipt("infra", "node", pair.Guest.AuditID) || got == CleanupReceipt("foreign-receipt", "node", pair.Guest.AuditID) {
		t.Fatal("incorrect binding")
	}
	pair.Guest.AuditID = "foreign-receipt"
	if confirm(ctx, pair) || cleanupDigest(ctx) != "" || cleanupDigest(t.Context()) != "" {
		t.Fatal("mixed observations")
	}
}

func TestContendedReceipt(t *testing.T) {
	obj := &infra.ZStackMachine{ObjectMeta: meta.ObjectMeta{UID: "receipt-machine", Generation: 2}}
	const node, audit = "receipt-node", "receipt-audit"
	cond := cleanupCondition(obj, vm.CleanupConfirmed)
	cond.Message = CleanupReceipt(obj.UID, node, audit)
	obj.Status.Conditions = []meta.Condition{cond}
	if !matchingReceipt(obj, node, audit) || matchingReceipt(obj, node, "") || matchingReceipt(obj, "unknown-node", audit) || matchingReceipt(obj, node, "changed-audit") {
		t.Fatal("receipt identity mismatch")
	}
	obj.Generation++
	if matchingReceipt(obj, node, audit) {
		t.Fatal("stale receipt")
	}
}

func TestWithdrawnReceipt(t *testing.T) {
	obj := &infra.ZStackMachine{ObjectMeta: meta.ObjectMeta{UID: "original-infra", Generation: 2}}
	const node, audit = "original-node", "protected-audit"
	first := cleanupCondition(obj, vm.CleanupConfirmed)
	first.Message = CleanupReceipt(obj.UID, node, audit)
	obj.Status.Conditions = []meta.Condition{first}
	unknown := cleanupCondition(obj, vm.CleanupUnverified)
	if unknown.Status != meta.ConditionUnknown || !strings.HasSuffix(unknown.Message, first.Message) {
		t.Fatal("lost the withdrawn receipt after verification became unknown")
	}
	next := CleanupReceipt(obj.UID, node, "new-challenge")
	if receiptReason(obj, first.Message) != vm.CleanupConfirmed || receiptReason(obj, next) != vm.CleanupUnverified {
		t.Fatal("replaced a live signature without invalidation")
	}
	obj.Status.Conditions = []meta.Condition{unknown}
	restarted := obj.DeepCopy()
	if cleanupCondition(restarted, vm.CleanupUnverified).Message != unknown.Message ||
		!CleanupReceiptWithdrawn(restarted, node, audit) || CleanupReceiptWithdrawn(restarted, "wrong", audit) ||
		receiptReason(restarted, first.Message) != vm.CleanupUnverified || receiptReason(restarted, "") != vm.CleanupUnverified ||
		receiptReason(restarted, next) != vm.CleanupConfirmed {
		t.Fatal("withdrawn observation replayed or fresh challenge rejected")
	}
	restarted.Status.Conditions[0] = cleanupCondition(restarted, vm.CleanupUnavailable)
	restarted.Status.Conditions[0].LastTransitionTime = meta.NewTime(time.Now().Add(time.Minute))
	if !CleanupReceiptWithdrawn(restarted, node, audit) || receiptReason(restarted, next) != vm.CleanupUnverified {
		t.Fatal("lost withdrawal or accepted an unordered replacement")
	}
	restarted.Status.Conditions[0].Message = withdrawnPrefix + audit
	if strings.Contains(cleanupCondition(restarted, vm.CleanupUnverified).Message, audit) {
		t.Fatal("copied an untrusted audit identifier")
	}
}
