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

package cluster

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

const (
	sampleObject = "instance-01"
	secretMarker = "DO-NOT-PRINT-TEST-BODY"
)

func assertSafe(t *testing.T, got any) {
	t.Helper()
	b, err := json.Marshal(got)
	if err != nil || strings.Contains(string(b), secretMarker) {
		t.Fatal("diagnostics exposed source data")
	}
}

func failedCondition(kind, reason string) metav1.Condition {
	return metav1.Condition{Type: kind, Reason: reason, Message: secretMarker, Status: metav1.ConditionFalse, ObservedGeneration: 2}
}

func TestFiveDiagnostics(t *testing.T) {
	for _, tc := range []struct{ source, stage, reason, hint string }{
		{"NetworkUnsupported", "Network", "NetworkPreflightFailed", "DHCP"},
		{"WaitingForBootstrap", bootstrapStage, "WaitingForBootstrap", "CABPK"},
		{"AccessDenied", "Authorization", "PermissionDenied", "权限"},
		{"ImageNotFound", "Image", "ImageUnavailable", "摘要"},
		{"BindingConflict", "Identity", "IdentityConflict", "NodeRef"},
		{"JoinExpired", bootstrapStage, "BootstrapFailed", "隔离"},
		{"UserDataTruncated", bootstrapStage, "BootstrapFailed", "替换"},
		{secretMarker, "Provisioning", "ProvisioningPending", "禁止重复提交"},
	} {
		obs := []metav1.Condition{failedCondition(capi.ReadyCondition, tc.source), failedCondition(secretMarker, secretMarker)}
		result := DiagnoseConditions(sampleObject, 2, obs)
		assertSafe(t, result)
		if len(result.Blockers) != 1 || len(result.Additional) != 0 {
			t.Fatal("expected one diagnosis")
		}
		b := result.Blockers[0]
		if b.Object != sampleObject || b.Stage != tc.stage || b.Reason != tc.reason || !strings.Contains(b.Action, tc.hint) {
			t.Fatalf("invalid recovery instruction for %s", tc.stage)
		}
	}
}

func TestConditionRevisions(t *testing.T) {
	old := failedCondition(capi.ReadyCondition, "ImageNotFound")
	current := failedCondition(capi.ReadyCondition, "NetworkUnsupported")
	current.ObservedGeneration = 3
	cleaned := failedCondition(cleanupCondition, vm.CleanupFailed)
	for _, obs := range [][]metav1.Condition{{old, current}, {current, old}} {
		d := DiagnoseConditions(sampleObject, 3, obs)
		if len(d.Blockers) != 1 || d.Blockers[0].Reason != networkFailure {
			t.Fatal("stale condition masked current fault")
		}
	}
	current.Status = metav1.ConditionTrue
	d := DiagnoseConditions(sampleObject, 3, []metav1.Condition{old, current, cleaned})
	if len(d.Blockers)+len(d.Additional) != 0 {
		t.Fatal("replayed old failure after recovery")
	}
	for _, obs := range [][]metav1.Condition{nil, {old}, {current, current}} {
		d = DiagnoseConditions(sampleObject, 3, obs)
		if len(d.Blockers) != 1 || d.Blockers[0].Reason != "ConditionStale" {
			t.Fatal("accepted missing or ambiguous ready evidence")
		}
	}
}

func TestIndependentDiagnostics(t *testing.T) {
	ready := failedCondition(capi.ReadyCondition, "Provisioned")
	ready.Status = metav1.ConditionTrue
	for _, tc := range []struct{ kind, reason, want string }{
		{identityCondition, "DuplicateProviderID", identityFailure},
		{identityCondition, secretMarker, "IdentityUnverified"},
		{cleanupCondition, vm.CleanupUnavailable, vm.CleanupUnavailable},
		{cleanupCondition, vm.CleanupFailed, vm.CleanupFailed},
		{cleanupCondition, vm.IsolationFailed, vm.IsolationFailed},
		{cleanupCondition, vm.WaitingForConsumption, vm.WaitingForConsumption},
		{cleanupCondition, secretMarker, vm.CleanupUnverified},
	} {
		cnd := failedCondition(tc.kind, tc.reason)
		cnd.Status = metav1.ConditionUnknown
		d := DiagnoseConditions(sampleObject, 2, []metav1.Condition{ready, cnd})
		assertSafe(t, d)
		if len(d.Blockers) != 0 || len(d.Additional) != 1 || d.Additional[0].Reason != tc.want ||
			d.Additional[0].Object != sampleObject || d.Additional[0].Action == "" {
			t.Fatal("missing independent diagnosis")
		}
		cnd.Status = metav1.ConditionTrue
		if len(DiagnoseConditions(sampleObject, 2, []metav1.Condition{ready, cnd}).Additional) != 0 {
			t.Fatal("previous diagnosis survived recovery")
		}
	}
}

func TestLookupFailure(t *testing.T) {
	for _, tc := range []struct {
		reason c.Reason
		err    error
		want   string
	}{
		{c.NoFailure, fmt.Errorf("%s: %w", secretMarker, identity.ErrCredentialExpired), permissionFailure},
		{c.NoFailure, identity.ErrNetworkUnknown, networkFailure},
		{c.NoFailure, identity.ErrBootstrapBlocked, waitForBootstrap},
		{c.NoFailure, identity.ErrProjectMismatch, identityFailure},
		{c.PermissionDenied, nil, permissionFailure},
		{c.Conflict, nil, identityFailure},
		{c.NotFound, nil, "VMReadFailed"},
		{c.InvalidResponse, errors.New(secretMarker), "VMReadFailed"},
	} {
		d := DiagnoseLookupFailure(sampleObject, tc.reason, tc.err)
		assertSafe(t, d)
		if d.Object != sampleObject || d.Reason != tc.want || d.Stage == "" || d.Action == "" {
			t.Fatal("unsafe lookup classification")
		}
	}
	assertSafe(t, DiagnoseLookupFailure(secretMarker, c.Timeout, nil))
}
