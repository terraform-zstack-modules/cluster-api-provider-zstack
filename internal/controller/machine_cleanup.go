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
	"regexp"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

// BootstrapCleanupComplete is independent of infrastructure and Node readiness.
const BootstrapCleanupComplete = "BootstrapCleanupComplete"

// Select by the already authorized cluster, never by the user object alone.
func (r *ZStackMachineReconciler) cleanupFor(ctx context.Context) vm.CleanupChannel {
	if r.CleanupFor != nil {
		return r.CleanupFor(ctx)
	}
	return r.Cleanup
}

func (r *ZStackMachineReconciler) observeCleanup(ctx context.Context, j *machineJournal, obj *infrav1.ZStackMachine, node types.UID, result ctrl.Result) (ctrl.Result, error) {
	check := func(ctx context.Context) bool {
		current, record, err := j.read(ctx)
		if err != nil || record.State != vm.Claimed || current.ResourceVersion != obj.ResourceVersion {
			return false
		}
		p := &j.parents
		b := record.Intent.Operation.Binding
		id := identity.ProviderID(b)
		if p.machine.Spec.ProviderID != "" && p.machine.Spec.ProviderID != id ||
			current.Spec.ProviderID != "" && current.Spec.ProviderID != id ||
			!r.uniqueRetirement(ctx, &p.machine, b) {
			return false
		}
		authorized, err := r.CheckMachine(ctx, &p.owner, &p.infra, &p.machine, current)
		return err == nil && authorized != nil && authorized.Err() == nil
	}
	record, err := decodeRecord(obj)
	if err != nil || record.State != vm.Claimed {
		return result, nil
	}
	service := vm.BootstrapCleanup{Channel: r.cleanupFor(ctx), Check: check}
	reason, deferred := registration.RunCleanup(ctx, obj.UID, node, record, func(owned context.Context) string {
		return service.Reconcile(owned, record, node, false)
	})
	if deferred != "" && matchingReceipt(obj, node, deferred) {
		result.RequeueAfter = clusterRetry
		return result, nil
	}
	if reason == vm.CleanupConfirmed {
		reason = receiptReason(obj, cleanupDigest(ctx))
	}
	if reason != vm.CleanupConfirmed && service.Channel != nil {
		result.RequeueAfter = clusterRetry
	}
	return result, r.cleanupStatus(ctx, obj, reason)
}

// Only a verified deletion plan can enter cancellation. Do not wait for a
// workload NodeRef, or require an operational workload control plane.
func (r *ZStackMachineReconciler) cancelDelivery(ctx context.Context, obj *infrav1.ZStackMachine, plan deletionPlan, channel vm.CleanupChannel) (bool, error) {
	check := func(ctx context.Context) bool {
		fresh, err := r.refreshDeletion(ctx, plan)
		return err == nil && fresh.ResourceVersion == obj.ResourceVersion
	}
	if !check(ctx) {
		return false, nil
	}
	service := vm.BootstrapCleanup{Channel: channel, Check: check}
	reason := service.Reconcile(ctx, plan.create, "", true)
	before := obj.ResourceVersion
	err := r.cleanupStatus(ctx, obj, reason)
	// A status update advances the CAS revision used by the retirement claim.
	return reason == vm.CleanupConfirmed && before == obj.ResourceVersion && check(ctx), err
}

const withdrawnPrefix = "Withdrawn "

var receiptPattern = regexp.MustCompile(`^Receipt sha256:[0-9a-f]{64}$`)

// Only a digest emitted by this controller may be copied into a tombstone.
// The tombstone can require a new challenge, never grant permission.
func priorReceipt(obj *infrav1.ZStackMachine) (string, bool) {
	c := meta.FindStatusCondition(obj.Status.Conditions, BootstrapCleanupComplete)
	if c == nil {
		return "", false
	}
	if c.Status == metav1.ConditionTrue && c.Reason == vm.CleanupConfirmed && receiptPattern.MatchString(c.Message) {
		return c.Message, true
	}
	if msg, ok := strings.CutPrefix(c.Message, withdrawnPrefix); ok && c.Status == metav1.ConditionUnknown &&
		(c.Reason == vm.CleanupUnverified || c.Reason == vm.CleanupUnavailable) && receiptPattern.MatchString(msg) {
		return msg, false
	}
	return "", false
}

// CleanupReceiptWithdrawn identifies an invalidated observation for this
// machine and node even after the controller restarts.
func CleanupReceiptWithdrawn(obj *infrav1.ZStackMachine, node types.UID, audit string) bool {
	prior, live := priorReceipt(obj)
	return !live && prior != "" && prior == CleanupReceipt(obj.UID, node, audit)
}

func receiptReason(obj *infrav1.ZStackMachine, next string) string {
	prior, live := priorReceipt(obj)
	if prior == "" {
		return vm.CleanupConfirmed
	}
	// Never replace a live signature without a separate withdrawal.
	if !receiptPattern.MatchString(next) || live != (prior == next) {
		return vm.CleanupUnverified
	}
	// Kubernetes serializes transition times at whole-second resolution.
	// A new positive transition must be strictly later than the withdrawal.
	if !live {
		c := meta.FindStatusCondition(obj.Status.Conditions, BootstrapCleanupComplete)
		if !time.Now().Truncate(time.Second).After(c.LastTransitionTime.Time) {
			return vm.CleanupUnverified
		}
	}
	return vm.CleanupConfirmed
}

func cleanupCondition(obj *infrav1.ZStackMachine, reason string) metav1.Condition {
	cond := metav1.Condition{Type: BootstrapCleanupComplete, ObservedGeneration: obj.Generation, Status: metav1.ConditionFalse, Reason: reason}
	switch reason {
	case vm.CleanupConfirmed:
		cond.Status = metav1.ConditionTrue
	case vm.CleanupUnavailable, vm.CleanupUnverified:
		cond.Status = metav1.ConditionUnknown
		cond.Message = "Verify the original instance binding and both bootstrap channels."
		if prior, _ := priorReceipt(obj); prior != "" {
			cond.Message = withdrawnPrefix + prior
		}
	case vm.CleanupFailed, vm.IsolationFailed:
		cond.Message = "Check isolation and removal permissions on the original instance. Do not resend bootstrap data."
	}
	return cond
}

func (r *ZStackMachineReconciler) cleanupStatus(ctx context.Context, obj *infrav1.ZStackMachine, reason string) error {
	cond := cleanupCondition(obj, reason)
	if reason == vm.CleanupConfirmed {
		cond.Message = cleanupDigest(ctx)
	}
	before := obj.DeepCopy()
	if !meta.SetStatusCondition(&obj.Status.Conditions, cond) {
		return nil
	}
	return r.Status().Patch(ctx, obj, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{}))
}

// Contention creates no receipt. Preserve the previous observation only
// for the exact same node, machine, generation and still-mounted audit.
func matchingReceipt(obj *infrav1.ZStackMachine, node types.UID, audit string) bool {
	digest := CleanupReceipt(obj.UID, node, audit)
	cond := meta.FindStatusCondition(obj.Status.Conditions, BootstrapCleanupComplete)
	return digest != "" && cond != nil && cond.ObservedGeneration == obj.Generation && cond.Status == metav1.ConditionTrue && cond.Reason == vm.CleanupConfirmed && cond.Message == digest
}
