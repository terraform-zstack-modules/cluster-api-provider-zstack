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
	"encoding/json"

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

const (
	retirementCondition = "RetirementComplete"
	waitingForCAPI      = "WaitingForMachineDeletion"
	canceledCreate      = "CanceledBeforeSubmission"
)

// HandoffVerifier checks a completed, scoped cancellation handoff against
// current evidence. It is installed only for unattended management.
type HandoffVerifier func(context.Context, *infrav1.ZStackMachine, vm.CreateRecord) bool

// HandoffRecheck runs while a platform session is held. Only direct reads
// of management state are allowed, including the original root binding.
type HandoffRecheck func(context.Context, *infrav1.ZStackMachine, vm.CreateRecord, string) bool

type deletionPlan struct {
	target identity.BindingTarget
	create vm.CreateRecord
	claim  *vm.RetireClaim
}

// Both timestamps and CAPI's current wait phase are required. In particular
// a direct delete on the infrastructure object cannot skip the drain hooks.
// During cluster teardown CAPI may itself decide not to drain.
func deletionRequested(m *clusterv1.Machine) bool {
	cond := meta.FindStatusCondition(m.Status.Conditions, clusterv1.MachineDeletingCondition)
	return m.DeletionTimestamp != nil && cond != nil && cond.ObservedGeneration == m.Generation &&
		cond.Status == metav1.ConditionTrue && cond.Reason == clusterv1.MachineDeletingWaitingForInfrastructureDeletionReason
}

func (r *ZStackMachineReconciler) deleteMachine(ctx context.Context, obj *infrav1.ZStackMachine) (ctrl.Result, error) {
	if !controllerutil.ContainsFinalizer(obj, infrav1.MachineFinalizer) {
		return ctrl.Result{}, nil
	}
	p, err := r.parents(ctx, obj)
	if err != nil || !deletionRequested(&p.machine) {
		return r.holdMachine(ctx, obj, waitingForCAPI)
	}
	authorized, err := r.CheckMachine(ctx, &p.owner, &p.infra, &p.machine, obj)
	if err != nil || authorized == nil {
		return r.holdMachine(ctx, obj, vm.RetireDenied)
	}
	plan, err := r.deletionPlan(authorized, obj, p)
	if err != nil {
		return r.holdMachine(ctx, obj, vm.RetireConflict)
	}
	if plan.create.State != vm.Claimed {
		if !neverSubmitted(obj, p.machine.Spec.ProviderID, plan) {
			return r.holdMachine(ctx, obj, vm.RetireConflict)
		}
		return r.finishDeletion(authorized, obj, plan, vm.RetireResult{Reason: canceledCreate})
	}
	// Take the site turn outside the tenant pool. Handoff verification and
	// the final inventory check inside the retirement CAS both borrow from
	// the gateway and must not be separated by a competing cancellation.
	var result ctrl.Result
	err = registration.RunRetirement(authorized, func(owned context.Context) error {
		var e error
		result, e = r.retireClaimed(owned, obj, plan)
		return e
	})
	if err == registration.ErrCleanupBusy {
		return ctrl.Result{RequeueAfter: clusterRetry}, nil
	}
	return result, err
}

func (r *ZStackMachineReconciler) retireClaimed(authorized context.Context, obj *infrav1.ZStackMachine, plan deletionPlan) (ctrl.Result, error) {
	// A committed retirement claim resumes observation only. Never start a
	// second cleanup against an instance that may already be recycled.
	if plan.claim == nil && (r.ConfirmHandoff != nil || r.RecheckHandoff != nil) {
		if r.ConfirmHandoff == nil || r.RecheckHandoff == nil || !r.handoffReady(authorized, obj, plan) {
			return ctrl.Result{RequeueAfter: clusterRetry}, nil
		}
	} else if channel := r.cleanupFor(authorized); channel != nil && plan.claim == nil {
		if done, err := r.cancelDelivery(authorized, obj, plan, channel); err != nil || !done {
			return ctrl.Result{RequeueAfter: clusterRetry}, err
		}
	}
	return r.recycleMachine(authorized, obj, plan)
}

// Revalidate CAPI, ownership and authority around the external check. An
// invalid handoff cannot fall back to a different cleanup channel.
func (r *ZStackMachineReconciler) handoffReady(ctx context.Context, obj *infrav1.ZStackMachine, plan deletionPlan) bool {
	current, err := r.refreshDeletion(ctx, plan)
	if err != nil || current.ResourceVersion != obj.ResourceVersion || !r.ConfirmHandoff(ctx, current, plan.create) {
		return false
	}
	fresh, err := r.refreshDeletion(ctx, plan)
	return err == nil && fresh.ResourceVersion == obj.ResourceVersion && ctx.Err() == nil
}

func neverSubmitted(obj *infrav1.ZStackMachine, machineID string, plan deletionPlan) bool {
	_, pinned := obj.Annotations[infrav1.NodeUIDAnnotation]
	receipt := obj.Status.Operation
	initialized := obj.Status.Initialization.Provisioned
	return !pinned && plan.claim == nil && machineID == "" && obj.Spec.ProviderID == "" && obj.Status.VMUUID == "" && len(obj.Status.Addresses) == 0 &&
		(initialized == nil || !*initialized) && (receipt == nil || receipt.ID == plan.create.Intent.Operation.ID && receipt.Type == "Create" && receipt.TaskID == "")
}

func (r *ZStackMachineReconciler) deletionPlan(ctx context.Context, obj *infrav1.ZStackMachine, p machineParents) (deletionPlan, error) {
	var empty deletionPlan
	record, err := decodeRecord(obj)
	if err != nil || obj.DeletionTimestamp == nil || clusterPaused(obj) || !deletionRequested(&p.machine) ||
		record.Parameters != obj.Spec.MachineParameters || record.ConnectionSecret != p.infra.Spec.ConnectionSecret {
		return empty, vm.ErrCreateInput
	}
	op := record.Intent.Operation
	target := identity.BindingTarget{Key: client.ObjectKeyFromObject(obj), InfrastructureUID: obj.UID, MachineUID: p.machine.UID, ClusterUID: p.owner.UID, Scope: op.Binding.Scope}
	store := identity.BindingStore{Reader: r.APIReader, Authorize: r.Authorize}
	saved, err := store.Read(ctx, target)
	if err != nil || saved != op || !matchesRetirement(p, record) || !r.uniqueRetirement(ctx, &p.machine, op.Binding) {
		return empty, identity.ErrOwnerMismatch
	}
	plan := deletionPlan{target: target, create: record}
	if raw, found := obj.Annotations[infrav1.RetireClaimAnnotation]; found {
		var claim vm.RetireClaim
		if json.Unmarshal([]byte(raw), &claim) != nil || claim.Operation != vm.RetireOperation(op) || claim.RootVolumeUUID == "" {
			return empty, vm.ErrCreateInput
		}
		canonical, err := json.Marshal(claim)
		if err != nil || string(canonical) != raw {
			return empty, vm.ErrCreateInput
		}
		plan.claim = &claim
	}
	return plan, nil
}

// Existing management references can disprove a match. Missing NodeRef
// during cancellation or a lost workload API must not prevent cleanup.
func (r *ZStackMachineReconciler) uniqueRetirement(ctx context.Context, m *clusterv1.Machine, b c.Binding) bool {
	if m.Status.NodeRef.IsDefined() && m.Status.NodeRef.Name != "node-"+b.VMUUID {
		return false
	}
	var list clusterv1.MachineList
	return r.APIReader.List(ctx, &list, client.InNamespace(m.Namespace)) == nil && checkMachineLinks(m, identity.ProviderID(b), list.Items) == ""
}

func matchesRetirement(p machineParents, record vm.CreateRecord) bool {
	b := record.Intent.Operation.Binding
	if id := p.machine.Spec.ProviderID; id != "" && id != identity.ProviderID(b) {
		return false
	}
	if p.infra.Status.OwnedEndpointID != "" {
		return false
	}
	binding, found, err := cluster.ReadBinding(&p.infra, p.owner.UID)
	if err != nil {
		return false
	}
	// Prepared can legitimately predate infrastructure readiness. Managed v0.1
	// has no provider-owned LB members and only borrows a first-host address.
	if !found {
		return record.State == vm.Prepared
	}
	if binding.Key.Scope != b.Scope || !matchesDeletionScope(&p.infra, &p.owner, binding) {
		return false
	}
	_, control := p.machine.Labels[clusterv1.MachineControlPlaneLabel]
	if control && binding.Policy == infrav1.EndpointManaged {
		return record.Intent.FixedIP == binding.Endpoint.Host
	}
	return record.Intent.FixedIP == ""
}

func (r *ZStackMachineReconciler) recycleMachine(ctx context.Context, obj *infrav1.ZStackMachine, plan deletionPlan) (ctrl.Result, error) {
	var createTask string
	if receipt := obj.Status.Operation; receipt != nil && receipt.ID == plan.create.Intent.Operation.ID {
		createTask = receipt.TaskID
	}
	service := vm.Retirement{Sessions: r.Sessions, Authorize: r.AuthorizeRetirement, Claim: func(ctx context.Context, claim vm.RetireClaim) c.Decision {
		return r.claimRetirement(ctx, plan, claim)
	}}
	result := service.Retire(ctx, plan.create, plan.claim, createTask)
	// The adapter may have changed resourceVersion by committing the claim.
	latest := &infrav1.ZStackMachine{}
	if r.APIReader.Get(ctx, plan.target.Key, latest) != nil || latest.UID != obj.UID || clusterPaused(latest) || !controllerutil.ContainsFinalizer(latest, infrav1.MachineFinalizer) {
		return ctrl.Result{RequeueAfter: clusterRetry}, nil
	}
	if result.Recycled {
		if latest.ResourceVersion != obj.ResourceVersion {
			return ctrl.Result{RequeueAfter: clusterRetry}, nil
		}
		return r.finishDeletion(ctx, latest, plan, result)
	}
	return ctrl.Result{RequeueAfter: clusterRetry}, r.retirementStatus(ctx, latest, result, false)
}

// The session is already borrowed. Only direct management reads and CAS
// writes are allowed here. Never treat an uncertain patch as a won claim.
func (r *ZStackMachineReconciler) claimRetirement(ctx context.Context, plan deletionPlan, claim vm.RetireClaim) c.Decision {
	if plan.claim != nil || claim.Operation != vm.RetireOperation(plan.create.Intent.Operation) || claim.RootVolumeUUID == "" {
		return c.Denied
	}
	obj, err := r.refreshDeletion(ctx, plan)
	if err != nil || obj.ResourceVersion != plan.create.Revision {
		return c.Unverified
	}
	if r.ConfirmHandoff != nil && (r.RecheckHandoff == nil || !r.RecheckHandoff(ctx, obj.DeepCopy(), plan.create, claim.RootVolumeUUID) || ctx.Err() != nil) {
		return c.Unverified
	}
	raw, err := json.Marshal(claim)
	if err != nil {
		return c.Denied
	}
	patch := client.MergeFromWithOptions(obj.DeepCopy(), client.MergeFromWithOptimisticLock{})
	obj.Annotations[infrav1.RetireClaimAnnotation] = string(raw)
	if r.Patch(ctx, obj, patch) != nil {
		return c.Unverified
	}
	plan.claim = &claim
	saved, err := r.refreshDeletion(ctx, plan)
	if err != nil || saved.ResourceVersion != obj.ResourceVersion || ctx.Err() != nil {
		return c.Unverified
	}
	return c.Allowed
}

func (r *ZStackMachineReconciler) refreshDeletion(ctx context.Context, plan deletionPlan) (*infrav1.ZStackMachine, error) {
	obj := &infrav1.ZStackMachine{}
	if r.APIReader.Get(ctx, plan.target.Key, obj) != nil {
		return nil, identity.ErrBindingUnavailable
	}
	p, err := r.parents(ctx, obj)
	if err != nil {
		return nil, err
	}
	fresh, err := r.deletionPlan(ctx, obj, p)
	if err != nil {
		return nil, err
	}
	plan.create.Revision = fresh.create.Revision
	if plan.target != fresh.target || plan.create != fresh.create || !equality.Semantic.DeepEqual(plan.claim, fresh.claim) {
		return nil, identity.ErrBindingImmutable
	}
	if _, err = r.CheckMachine(ctx, &p.owner, &p.infra, &p.machine, obj); err != nil {
		return nil, identity.ErrAccessDenied
	}
	if plan.create.State == vm.Claimed {
		if r.AuthorizeRetirement == nil || r.AuthorizeRetirement(ctx, plan.create.Intent.Operation.Binding) != c.Allowed {
			return nil, identity.ErrAccessDenied
		}
	} else if !neverSubmitted(obj, p.machine.Spec.ProviderID, plan) {
		return nil, identity.ErrBindingImmutable
	}
	return obj, nil
}

func (r *ZStackMachineReconciler) finishDeletion(ctx context.Context, obj *infrav1.ZStackMachine, plan deletionPlan, result vm.RetireResult) (ctrl.Result, error) {
	retry := ctrl.Result{RequeueAfter: clusterRetry}
	fresh, err := r.refreshDeletion(ctx, plan)
	if err != nil || fresh.ResourceVersion != obj.ResourceVersion {
		return retry, nil
	}
	if err = r.retirementStatus(ctx, obj, result, true); err != nil {
		return retry, err
	}
	fresh, err = r.refreshDeletion(ctx, plan)
	if err != nil || fresh.ResourceVersion != obj.ResourceVersion {
		return retry, nil
	}
	patch := client.MergeFromWithOptions(fresh.DeepCopy(), client.MergeFromWithOptimisticLock{})
	controllerutil.RemoveFinalizer(fresh, infrav1.MachineFinalizer)
	return ctrl.Result{}, r.Patch(ctx, fresh, patch)
}

func (r *ZStackMachineReconciler) holdMachine(ctx context.Context, obj *infrav1.ZStackMachine, reason string) (ctrl.Result, error) {
	return ctrl.Result{RequeueAfter: clusterRetry}, r.retirementStatus(ctx, obj, vm.RetireResult{Reason: reason}, false)
}

func (r *ZStackMachineReconciler) retirementStatus(ctx context.Context, obj *infrav1.ZStackMachine, result vm.RetireResult, done bool) error {
	before := obj.DeepCopy()
	cond := metav1.Condition{Type: retirementCondition, ObservedGeneration: obj.Generation, Status: metav1.ConditionFalse, Reason: result.Reason}
	if done {
		cond.Status = metav1.ConditionTrue
	}
	meta.SetStatusCondition(&obj.Status.Conditions, cond)
	var claim vm.RetireClaim
	if json.Unmarshal([]byte(obj.Annotations[infrav1.RetireClaimAnnotation]), &claim) == nil && claim.Operation.ID != "" {
		receipt := &infrav1.OperationReceipt{Type: "Retire", ID: claim.Operation.ID, TaskID: result.TaskID, Phase: result.Reason, LastTransitionTime: metav1.Now()}
		if old := obj.Status.Operation; old != nil && old.ID == receipt.ID {
			if receipt.TaskID == "" {
				receipt.TaskID = old.TaskID
			}
			if old.Phase == receipt.Phase {
				receipt.LastTransitionTime = old.LastTransitionTime
			}
		}
		obj.Status.Operation = receipt
	}
	if equality.Semantic.DeepEqual(before.Status, obj.Status) {
		return nil
	}
	return r.Status().Patch(ctx, obj, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{}))
}
