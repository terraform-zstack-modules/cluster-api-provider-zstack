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
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

// NodeIdentityVerified is independent of provisioning, Node Ready, cloud
// initialization taints and application readiness. It grants no write access.
const NodeIdentityVerified = "NodeIdentityVerified"

func identityCondition(obj *infrav1.ZStackMachine, status metav1.ConditionStatus, reason string) metav1.Condition {
	return metav1.Condition{Type: NodeIdentityVerified, Status: status, Reason: reason, ObservedGeneration: obj.Generation}
}

func (r *ZStackMachineReconciler) reportIdentity(ctx context.Context, j *machineJournal, obj *infrav1.ZStackMachine, status metav1.ConditionStatus, reason string) (ctrl.Result, error) {
	result := ctrl.Result{RequeueAfter: clusterRetry}
	if status == metav1.ConditionTrue {
		result.RequeueAfter = 2 * time.Minute
	}
	patch := client.MergeFromWithOptions(obj.DeepCopy(), client.MergeFromWithOptimisticLock{})
	if meta.SetStatusCondition(&obj.Status.Conditions, identityCondition(obj, status, reason)) {
		if err := r.Status().Patch(ctx, obj, patch); err != nil {
			return result, err
		}
	}
	var verified types.UID
	if status == metav1.ConditionTrue {
		verified = types.UID(obj.Annotations[infrav1.NodeUIDAnnotation])
	}
	return r.observeCleanup(ctx, j, obj, verified, result)
}

func (r *ZStackMachineReconciler) reconcileNodeIdentity(ctx context.Context, j *machineJournal, obj *infrav1.ZStackMachine, instance c.Instance) (ctrl.Result, error) {
	if r.Nodes == nil {
		return r.reportIdentity(ctx, j, obj, metav1.ConditionUnknown, "WorkloadReaderUnavailable")
	}
	p := &j.parents
	nodes, err := r.Nodes(ctx, &p.owner, &p.infra)
	if err != nil {
		return r.reportIdentity(ctx, j, obj, metav1.ConditionUnknown, "WorkloadReadFailed")
	}
	// The remote API can be slow. Recheck registration, the claim, current
	// owners and NodeRef before recording a result. Never infer a link by IP.
	current, record, err := j.read(ctx)
	if err != nil || record.State != vm.Claimed || current.ResourceVersion != obj.ResourceVersion {
		return ctrl.Result{RequeueAfter: clusterRetry}, nil
	}
	var machines clusterv1.MachineList
	if r.APIReader.List(ctx, &machines, client.InNamespace(obj.Namespace)) != nil {
		return r.reportIdentity(ctx, j, obj, metav1.ConditionUnknown, "MachineReadFailed")
	}
	if reason := checkMachineLinks(&p.machine, obj.Spec.ProviderID, machines.Items); reason != "" {
		return r.reportIdentity(ctx, j, obj, metav1.ConditionFalse, reason)
	}
	pinned, exists := obj.Annotations[infrav1.NodeUIDAnnotation]
	if exists && pinned == "" {
		return r.reportIdentity(ctx, j, obj, metav1.ConditionFalse, "NodeUIDMissing")
	}
	evidence := identity.NodeEvidence{Operation: record.Intent.Operation, Instance: instance, Machine: &p.machine, InfrastructureID: obj.Spec.ProviderID, PinnedUID: types.UID(pinned)}
	uid, reason := evidence.Verify(nodes)
	if uid == "" {
		return r.reportIdentity(ctx, j, obj, metav1.ConditionFalse, reason)
	}
	if !exists {
		// MachineNodeReference has only Name. Pin the initial Node UID on the
		// same protected object, never in recoverable status or on the Node.
		patch := client.MergeFromWithOptions(obj.DeepCopy(), client.MergeFromWithOptimisticLock{})
		obj.Annotations[infrav1.NodeUIDAnnotation] = string(uid)
		if err := r.Patch(ctx, obj, patch); err != nil {
			return ctrl.Result{}, err
		}
	}
	return r.reportIdentity(ctx, j, obj, metav1.ConditionTrue, reason)
}

func checkMachineLinks(want *clusterv1.Machine, id string, machines []clusterv1.Machine) string {
	found := false
	for i := range machines {
		m := &machines[i]
		if m.Spec.ClusterName != want.Spec.ClusterName {
			continue
		}
		if m.UID == want.UID {
			found = m.Name == want.Name && m.Generation == want.Generation && (m.DeletionTimestamp == nil) == (want.DeletionTimestamp == nil) && !clusterPaused(m) && m.Status.NodeRef == want.Status.NodeRef
			continue
		}
		if m.Spec.ProviderID == id || want.Status.NodeRef.IsDefined() && m.Status.NodeRef == want.Status.NodeRef {
			return "MachineIdentityConflict"
		}
	}
	if !found {
		return "MachineLinkChanged"
	}
	return ""
}
