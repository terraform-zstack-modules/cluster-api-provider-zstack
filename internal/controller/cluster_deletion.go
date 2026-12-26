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

	"k8s.io/apimachinery/pkg/types"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
)

const (
	unknownEndpoint  = "EndpointOwnershipUnknown"
	machinesRemain   = "WaitingForMachines"
	checkFailed      = "DependencyCheckFailed"
	pendingOperation = "WaitingForOperation"
	releasePending   = "EndpointReleasePending"
)

// EndpointInventory is only needed for independently owned bindings. Inspect
// must check a protected creation record against authenticated platform facts.
// ReleaseOnce must atomically claim that record before dispatch, recheck its
// ownership and backends, and never resubmit after an uncertain response.
// There is deliberately no network, reservation or frontend delete operation.
type EndpointInventory interface {
	Inspect(context.Context, cluster.Binding, types.UID) (EndpointEvidence, error)
	ReleaseOnce(context.Context, EndpointEvidence) error
}

type EndpointEvidence struct {
	Binding           cluster.Binding
	InfrastructureUID types.UID
	BindingID         string
	CreationVerified  bool
	Backends          int
	Pending           bool
	// Released requires a positive read-back for the same protected record.
	// A missing resource or a lost response is insufficient.
	Released bool
}

func (r *ZStackClusterReconciler) unknownOwner(ctx context.Context, infra *infrav1.ZStackCluster) (ctrl.Result, error) {
	if !infra.DeletionTimestamp.IsZero() && controllerutil.ContainsFinalizer(infra, ClusterFinalizer) {
		return r.waitForDeletion(ctx, infra, unknownEndpoint)
	}
	return ctrl.Result{}, nil
}

func (r *ZStackClusterReconciler) waitForDeletion(ctx context.Context, infra *infrav1.ZStackCluster, reason string) (ctrl.Result, error) {
	return r.publish(ctx, infra, cluster.Observation{Reason: reason, Recheck: true})
}

func (r *ZStackClusterReconciler) deleteCluster(ctx context.Context, infra *infrav1.ZStackCluster, owner *clusterv1.Cluster) (ctrl.Result, error) {
	if !controllerutil.ContainsFinalizer(infra, ClusterFinalizer) {
		return ctrl.Result{}, nil
	}
	binding, found, err := cluster.ReadBinding(infra, owner.UID)
	if err != nil || !found || !matchesDeletionScope(infra, owner, binding) {
		return r.waitForDeletion(ctx, infra, unknownEndpoint)
	}
	if op := infra.Status.Operation; op != nil && op.Phase != "Succeeded" {
		return r.waitForDeletion(ctx, infra, pendingOperation)
	}
	if reason := r.machineDependencies(ctx, infra, owner); reason != "" {
		return r.waitForDeletion(ctx, infra, reason)
	}

	evidence, reason := r.inspectEndpoint(ctx, infra, binding)
	if reason != "" {
		return r.waitForDeletion(ctx, infra, reason)
	}

	// Even a successful inventory read may have raced a change of owner, a
	// pause, or a new dependency. Always use the direct API reader here.
	if reason = r.machineDependencies(ctx, infra, owner); reason != "" {
		return r.waitForDeletion(ctx, infra, reason)
	}
	if !r.unchanged(ctx, owner, infra) {
		return ctrl.Result{RequeueAfter: clusterRetry}, nil
	}
	if evidence != nil && !evidence.Released {
		if err := r.Endpoints.ReleaseOnce(ctx, *evidence); err != nil {
			return r.waitForDeletion(ctx, infra, "EndpointReleaseUnknown")
		}
		return r.waitForDeletion(ctx, infra, releasePending)
	}
	before := infra.DeepCopy()
	controllerutil.RemoveFinalizer(infra, ClusterFinalizer)
	return ctrl.Result{}, r.Patch(ctx, infra, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{}))
}

func matchesDeletionScope(infra *infrav1.ZStackCluster, owner *clusterv1.Cluster, b cluster.Binding) bool {
	ep := owner.Spec.ControlPlaneEndpoint
	if ep != b.Endpoint && (b.Policy == infrav1.EndpointExternal || ep != (clusterv1.APIEndpoint{})) {
		return false
	}
	seen := infra.Status.VerifiedScope
	scope := b.Key.Scope
	return seen == nil || (seen.ConnectionID == scope.ConnectionID && seen.Project == scope.Project && seen.Platform == infrav1.Platform(scope.Platform))
}

func (r *ZStackClusterReconciler) unchanged(ctx context.Context, owner *clusterv1.Cluster, infra *infrav1.ZStackCluster) bool {
	var c clusterv1.Cluster
	var i infrav1.ZStackCluster
	return r.reader().Get(ctx, client.ObjectKeyFromObject(owner), &c) == nil && c.UID == owner.UID && c.ResourceVersion == owner.ResourceVersion &&
		r.reader().Get(ctx, client.ObjectKeyFromObject(infra), &i) == nil && i.UID == infra.UID && i.ResourceVersion == infra.ResourceVersion
}

func (r *ZStackClusterReconciler) inspectEndpoint(ctx context.Context, infra *infrav1.ZStackCluster, b cluster.Binding) (*EndpointEvidence, string) {
	observed := infra.Status.OwnedEndpointID
	// v0.1 only borrows a preallocated first-machine address. A reservation
	// ID, a matching IP, and status alone never authorize platform mutation.
	if b.Policy == infrav1.EndpointExternal || r.Endpoints == nil {
		if observed != "" {
			return nil, unknownEndpoint
		}
		return nil, ""
	}
	e, err := r.Endpoints.Inspect(ctx, b, infra.UID)
	if err != nil {
		return nil, checkFailed
	}
	if !e.CreationVerified || e.Binding != b || e.InfrastructureUID != infra.UID || e.BindingID == "" || e.BindingID == b.ReservationID || (observed != "" && observed != e.BindingID) {
		return nil, unknownEndpoint
	}
	if e.Pending {
		return nil, releasePending
	}
	if e.Backends != 0 {
		return nil, "WaitingForBackends"
	}
	return &e, ""
}

// Machine retirement owns the cloud receipt and keeps its own finalizer
// until recovery is verified, even while this cluster is deleting. Never
// infer that recovery succeeded from a missing VM observation or a label.
func (r *ZStackClusterReconciler) machineDependencies(ctx context.Context, infra *infrav1.ZStackCluster, owner *clusterv1.Cluster) string {
	ns := client.InNamespace(infra.Namespace)
	var machines clusterv1.MachineList
	if err := r.reader().List(ctx, &machines, ns); err != nil {
		return checkFailed
	}
	for i := range machines.Items {
		if machines.Items[i].Spec.ClusterName == owner.Name {
			return machinesRemain
		}
	}
	var vms infrav1.ZStackMachineList
	if err := r.reader().List(ctx, &vms, ns); err != nil {
		return checkFailed
	}
	for i := range vms.Items {
		if reason := machineDependency(&vms.Items[i], infra, owner); reason != "" {
			return reason
		}
	}
	return ""
}

func machineDependency(vm *infrav1.ZStackMachine, infra *infrav1.ZStackCluster, owner *clusterv1.Cluster) string {
	if vm.Labels[clusterv1.ClusterNameLabel] == owner.Name {
		return machinesRemain
	}
	// Project only the parent identifiers to catch orphaned machines. This
	// read cannot authorize any VM operation, which requires BindingStore.
	raw, ok := vm.Annotations[infrav1.InstanceBindingAnnotation]
	if ok {
		var parents struct {
			ClusterUID               types.UID `json:"clusterUID"`
			InfrastructureClusterUID types.UID `json:"infrastructureClusterUID"`
		}
		if json.Unmarshal([]byte(raw), &parents) != nil || parents.ClusterUID == "" || parents.InfrastructureClusterUID == "" {
			return "MachineOwnershipUnknown"
		}
		if parents.ClusterUID == owner.UID || parents.InfrastructureClusterUID == infra.UID {
			return machinesRemain
		}
	} else if vm.Spec.ProviderID != "" || vm.Status.VMUUID != "" || vm.Status.Operation != nil {
		return "MachineOwnershipUnknown"
	}
	return ""
}
