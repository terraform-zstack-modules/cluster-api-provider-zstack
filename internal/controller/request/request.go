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

package request

import (
	"context"
	"errors"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	flow "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
)

type Reconciler struct {
	API       client.Client
	Flow      flow.Flow
	Namespace string
	Owner     webhook.RequestOwner
}

var errRequest = errors.New("request reconciliation unavailable")

func (r *Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.API == nil || r.Flow == nil || r.Namespace == "" || r.Owner.PrincipalUID == "" {
		return errRequest
	}
	return ctrl.NewControllerManagedBy(mgr).For(&infra.ZStackClusterRequest{}).Complete(r)
}

func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var obj infra.ZStackClusterRequest
	if r.API == nil || r.Flow == nil || r.Namespace == "" || r.Owner.PrincipalUID == "" {
		return ctrl.Result{}, errRequest
	}
	if err := r.API.Get(ctx, req.NamespacedName, &obj); err != nil {
		return requestRetry(err)
	}
	if _, external := obj.Annotations[clusterv1.ManagedByAnnotation]; external {
		return ctrl.Result{}, nil
	}
	if owner, err := webhook.ReadRequestOwner(&obj); err != nil || obj.Namespace != r.Namespace || owner != r.Owner || obj.UID == "" || obj.Generation < 1 || obj.ResourceVersion == "" {
		return ctrl.Result{}, nil
	}
	deleting := obj.DeletionTimestamp != nil
	base := obj.DeepCopy()
	if !controllerutil.ContainsFinalizer(&obj, infra.RequestFinalizer) {
		if deleting || len(obj.Finalizers) != 0 {
			return ctrl.Result{}, nil
		}
		controllerutil.AddFinalizer(&obj, infra.RequestFinalizer)
		if err := r.API.Patch(ctx, &obj, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})); err != nil {
			return requestRetry(err)
		}
		return ctrl.Result{RequeueAfter: time.Second}, nil
	}
	if len(obj.Finalizers) != 1 {
		return ctrl.Result{}, nil
	}
	target := approval.Target{Key: req.NamespacedName, UID: obj.UID}
	var p flow.Progress
	var err error
	if deleting {
		p, err = r.Flow.Cancel(ctx, target)
		if err == nil && p.Stage == flow.Released {
			return ctrl.Result{}, nil
		}
	} else {
		p, err = r.Flow.Advance(ctx, target, obj.Generation)
	}
	if err != nil {
		p = flow.Progress{}
	}
	// Optimistic status writes reject changes of owner, generation and
	// deletion state even when they happen during the final probe.
	obj.Status = requestStatus(base, p)
	if !deleting && err != nil {
		obj.Status.Reason = flow.BlockedReason(err)
	}
	if obj.Status != base.Status {
		if e := r.API.Status().Patch(ctx, &obj, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})); e != nil {
			return requestRetry(e)
		}
	}
	return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
}

func requestRetry(err error) (ctrl.Result, error) {
	if apierrors.IsNotFound(err) {
		return ctrl.Result{}, nil
	}
	if apierrors.IsConflict(err) {
		return ctrl.Result{RequeueAfter: time.Second}, nil
	}
	return ctrl.Result{}, errRequest
}

func requestStatus(obj *infra.ZStackClusterRequest, p flow.Progress) infra.ZStackClusterRequestStatus {
	s := obj.Status
	s.ObservedGeneration, s.Phase, s.Reason = obj.Generation, "Blocked", "Unverified"
	if obj.DeletionTimestamp != nil {
		s.Phase, s.Reason = "Deleting", "CancellationUnconfirmed"
		if p.Stage == flow.Cancelling {
			s.Reason = "RetirementPending"
		}
		return s
	}
	if p.Stage == flow.Approving || p.Stage == flow.Submitting {
		s.Phase, s.Reason = "Pending", "ApprovalPending"
		if p.Stage == flow.Submitting {
			s.Reason = "SubmissionPending"
		}
		return s
	}
	cluster, infrastructure := string(p.ClusterUID), string(p.InfrastructureUID)
	if cluster == "" || infrastructure == "" || cluster == infrastructure ||
		s.ClusterUID != "" && s.ClusterUID != cluster || s.InfrastructureUID != "" && s.InfrastructureUID != infrastructure {
		return s
	}
	reason := map[flow.Stage]string{
		flow.Registered: "RegistrationVerified", flow.InfrastructureReady: "InfrastructureReady",
		flow.InstallingNetwork: "NetworkPending", flow.Scaling: "PoolConverging", flow.Draining: "DrainBlocked",
		flow.VerifyingCleanup: "CleanupPending", flow.Probing: "BusinessProbePending", flow.Delivered: "Delivered",
	}[p.Stage]
	if reason == "" {
		return s
	}
	s.ClusterUID, s.InfrastructureUID = cluster, infrastructure
	s.Phase, s.Reason = "Provisioning", reason
	if p.Stage == flow.Delivered {
		s.Phase = "Ready"
		if obj.Spec.WorkerReplicas == 1 {
			s.Phase, s.Reason = "Degraded", "SingleWorker"
		}
	}
	return s
}
