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

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
)

const (
	ClusterFinalizer = infrav1.ClusterFinalizer
	clusterKind      = "ZStackCluster"
	clusterRetry     = 15 * time.Second
)

// ZStackClusterReconciler reports network initialization independently of the
// workload API. Cached watch objects are only used to schedule reads.
type ZStackClusterReconciler struct {
	client.Client
	Scheme    *runtime.Scheme
	APIReader client.Reader
	Observer  cluster.Observer
	Endpoints EndpointInventory
}

// +kubebuilder:rbac:groups=cluster.x-k8s.io,resources=clusters,verbs=get;list;watch
// +kubebuilder:rbac:groups=cluster.x-k8s.io,resources=machines,verbs=list
// +kubebuilder:rbac:groups=infrastructure.cluster.x-k8s.io,resources=zstackclusters,verbs=get;list;watch;patch
// +kubebuilder:rbac:groups=infrastructure.cluster.x-k8s.io,resources=zstackclusters/status,verbs=patch
// +kubebuilder:rbac:groups=infrastructure.cluster.x-k8s.io,resources=zstackclusters/finalizers,verbs=update

func clusterPaused(obj client.Object) bool {
	_, paused := obj.GetAnnotations()[clusterv1.PausedAnnotation]
	_, external := obj.GetAnnotations()[clusterv1.ManagedByAnnotation]
	return paused || external
}

// CAPI uses a non-controller owner reference on non-topology clusters.
func clusterOwner(infra *infrav1.ZStackCluster) *metav1.OwnerReference {
	var found *metav1.OwnerReference
	for i := range infra.OwnerReferences {
		ref := &infra.OwnerReferences[i]
		if ref.Kind != "Cluster" || ref.APIVersion != clusterv1.GroupVersion.String() {
			continue
		}
		if found != nil || ref.UID == "" || ref.Name == "" {
			return nil
		}
		found = ref
	}
	return found
}

func clusterRequests(_ context.Context, obj client.Object) []ctrl.Request {
	owner, ok := obj.(*clusterv1.Cluster)
	if !ok {
		return nil
	}
	ref := owner.Spec.InfrastructureRef
	if ref.APIGroup != infrav1.GroupVersion.Group || ref.Kind != clusterKind || ref.Name == "" {
		return nil
	}
	return []ctrl.Request{{NamespacedName: client.ObjectKey{Namespace: owner.Namespace, Name: ref.Name}}}
}

func (r *ZStackClusterReconciler) reader() client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return r.Client
}

func (r *ZStackClusterReconciler) Reconcile(ctx context.Context, request ctrl.Request) (ctrl.Result, error) {
	infra := &infrav1.ZStackCluster{}
	if err := r.reader().Get(ctx, request.NamespacedName, infra); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	ref := clusterOwner(infra)
	if clusterPaused(infra) {
		return ctrl.Result{}, nil
	}
	if ref == nil {
		return r.unknownOwner(ctx, infra)
	}
	owner := &clusterv1.Cluster{}
	key := client.ObjectKey{Namespace: infra.Namespace, Name: ref.Name}
	if err := r.reader().Get(ctx, key, owner); err != nil {
		if client.IgnoreNotFound(err) == nil {
			return r.unknownOwner(ctx, infra)
		}
		return ctrl.Result{}, err
	}
	targets := clusterRequests(ctx, owner)
	if clusterPaused(owner) || (owner.Spec.Paused != nil && *owner.Spec.Paused) {
		return ctrl.Result{}, nil
	}
	if owner.UID != ref.UID || len(targets) != 1 || targets[0] != request {
		return r.unknownOwner(ctx, infra)
	}
	if !infra.DeletionTimestamp.IsZero() {
		return r.deleteCluster(ctx, infra, owner)
	}
	if !owner.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}
	observation := r.Observer.Observe(ctx, owner, infra)
	// The owner may have been replaced, paused or edited during the network read.
	var latest clusterv1.Cluster
	if err := r.reader().Get(ctx, key, &latest); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if latest.ResourceVersion != owner.ResourceVersion || latest.UID != owner.UID {
		return ctrl.Result{RequeueAfter: time.Second}, nil
	}
	return r.publish(ctx, infra, observation)
}

func (r *ZStackClusterReconciler) publish(ctx context.Context, infra *infrav1.ZStackCluster, obs cluster.Observation) (ctrl.Result, error) {
	if b := obs.Binding; b != nil {
		before := infra.DeepCopy()
		if infra.Annotations == nil {
			infra.Annotations = map[string]string{}
		}
		if _, exists := infra.Annotations[infrav1.ClusterBindingAnnotation]; !exists {
			raw, err := b.Encode()
			if err != nil {
				return ctrl.Result{}, err
			}
			infra.Annotations[infrav1.ClusterBindingAnnotation] = raw
		}
		controllerutil.AddFinalizer(infra, ClusterFinalizer)
		if b.Policy == infrav1.EndpointManaged && infra.Spec.ControlPlaneEndpoint == nil {
			infra.Spec.ControlPlaneEndpoint = &b.Endpoint
		}
		// Pin ownership and managed endpoint in one optimistic object patch. The
		// API reply carries the new generation used for the status observation.
		if !equality.Semantic.DeepEqual(before, infra) {
			if err := r.Patch(ctx, infra, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); err != nil {
				return ctrl.Result{}, err
			}
		}
	}
	before := infra.DeepCopy()
	condition := metav1.Condition{Type: clusterv1.ReadyCondition, ObservedGeneration: infra.Generation, Reason: obs.Reason, Status: metav1.ConditionFalse}
	if b := obs.Binding; b != nil {
		scope := b.Key.Scope
		infra.Status.VerifiedScope = &infrav1.VerifiedScope{Platform: infrav1.Platform(scope.Platform), Project: scope.Project, ConnectionID: scope.ConnectionID}
		infra.Status.Initialization.Provisioned = new(true)
		condition.Status = metav1.ConditionTrue
	}
	meta.SetStatusCondition(&infra.Status.Conditions, condition)
	if !equality.Semantic.DeepEqual(before.Status, infra.Status) {
		if err := r.Status().Patch(ctx, infra, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); err != nil {
			return ctrl.Result{}, err
		}
	}
	if obs.Recheck {
		return ctrl.Result{RequeueAfter: clusterRetry}, nil
	}
	return ctrl.Result{RequeueAfter: 2 * time.Minute}, nil
}

func (r *ZStackClusterReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.APIReader == nil {
		r.APIReader = mgr.GetAPIReader()
	}
	return ctrl.NewControllerManagedBy(mgr).For(&infrav1.ZStackCluster{}).
		Watches(&clusterv1.Cluster{}, handler.EnqueueRequestsFromMapFunc(clusterRequests)).
		Named("zstackcluster").Complete(r)
}
