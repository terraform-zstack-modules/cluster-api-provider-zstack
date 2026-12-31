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

package workload

import (
	"context"
	"errors"
	"net/http"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
)

// Component exposes only rollout counts, never pod specifications, events,
// image names or error messages from a workload API.
type Component struct {
	Installed, Ready, ImageBlocked bool
	Desired, Available             int32
}

type Snapshot struct {
	ClusterUID               types.UID
	ObservedAt               time.Time
	Nodes                    []corev1.Node
	Calico, Controllers, DNS Component
	DNSPublished             bool
}

const (
	systemApps  = "/apis/apps/v1/namespaces/kube-system/"
	deployments = systemApps + "deployments/"
	dnsName     = "coredns"
	agents      = "calico-node"
	controllers = "calico-kube-controllers"
	dnsService  = "kube-dns"
	dnsSlices   = "/apis/discovery.k8s.io/v1/namespaces/kube-system/endpointslices?labelSelector=kubernetes.io%2Fservice-name%3Dkube-dns"
	dnsPods     = "/api/v1/namespaces/kube-system/pods?labelSelector=k8s-app%3Dkube-dns"
)

// Readiness never uses earlier successes. A missing named component is a
// diagnostic observation. A failed or incomplete list invalidates this round.
func (r Reader) Readiness(ctx context.Context, owner *clusterv1.Cluster, infra *infrav1.ZStackCluster) (Snapshot, error) {
	var snap Snapshot
	err := r.observe(ctx, owner, infra, func(ctx context.Context, api *workloadAPI) error {
		var err error
		snap.Nodes, err = api.list(ctx)
		if err != nil {
			return err
		}
		return api.network(ctx, &snap)
	})
	if err != nil {
		return Snapshot{}, ErrUnavailable
	}
	snap.ObservedAt = time.Now().UTC()
	snap.ClusterUID = owner.UID
	return snap, nil
}

// ReadNetwork reads only networking rollouts and DNS publication using a
// trusted, already authenticated workload connection. It does not require
// nodes to be Ready and does not establish overall cluster readiness.
func ReadNetwork(ctx context.Context, client *http.Client, origin string) (Snapshot, error) {
	var snap Snapshot
	api := workloadAPI{origin: origin, client: client}
	if client == nil || api.network(ctx, &snap) != nil || ctx.Err() != nil {
		return Snapshot{}, ErrUnavailable
	}
	snap.ObservedAt = time.Now().UTC()
	return snap, nil
}

func (api *workloadAPI) network(ctx context.Context, snap *Snapshot) error {
	var err error
	snap.Calico, err = api.calico(ctx)
	if err != nil {
		return err
	}
	snap.Controllers, err = api.deployment(ctx, controllers)
	if err != nil {
		return err
	}
	snap.DNS, err = api.deployment(ctx, dnsName)
	if err != nil || !snap.DNS.Installed {
		return err
	}
	if snap.DNS.Ready {
		snap.DNSPublished, err = api.published(ctx)
	} else {
		snap.DNS.ImageBlocked, err = api.imageBlocked(ctx)
	}
	return err
}

func validComponent(meta metav1.ObjectMeta, name string) bool {
	return meta.Name == name && meta.Namespace == metav1.NamespaceSystem && meta.UID != "" && meta.Generation > 0 && meta.DeletionTimestamp == nil
}

func (api *workloadAPI) calico(ctx context.Context) (Component, error) {
	var d appsv1.DaemonSet
	if err := api.get(ctx, systemApps+"daemonsets/"+agents, &d); err != nil {
		if errors.Is(err, errNotFound) {
			return Component{}, nil
		}
		return Component{}, err
	}
	if !validComponent(d.ObjectMeta, agents) || d.Kind != "DaemonSet" || d.APIVersion != appsv1.SchemeGroupVersion.String() {
		return Component{}, ErrUnavailable
	}
	s := d.Status
	want := s.DesiredNumberScheduled
	ready := s.ObservedGeneration == d.Generation && want > 0 && s.NumberMisscheduled == 0 && s.UpdatedNumberScheduled == want &&
		s.NumberAvailable == want && s.NumberReady == want && s.NumberUnavailable == 0
	return Component{Installed: true, Ready: ready, Desired: want, Available: s.NumberAvailable}, nil
}

func (api *workloadAPI) deployment(ctx context.Context, name string) (Component, error) {
	var d appsv1.Deployment
	if err := api.get(ctx, deployments+name, &d); err != nil {
		if errors.Is(err, errNotFound) {
			return Component{}, nil
		}
		return Component{}, err
	}
	if !validComponent(d.ObjectMeta, name) || d.Kind != "Deployment" || d.APIVersion != appsv1.SchemeGroupVersion.String() || d.Spec.Replicas == nil {
		return Component{}, ErrUnavailable
	}
	s := d.Status
	want := *d.Spec.Replicas
	ready := s.ObservedGeneration == d.Generation && want > 0 && s.Replicas == want && s.UpdatedReplicas == want &&
		s.ReadyReplicas == want && s.AvailableReplicas == want && s.UnavailableReplicas == 0
	return Component{Installed: true, Ready: ready, Desired: want, Available: s.AvailableReplicas}, nil
}

func completeList(meta metav1.ListMeta) bool {
	return meta.ResourceVersion != "" && meta.Continue == "" && (meta.RemainingItemCount == nil || *meta.RemainingItemCount == 0)
}

func (api *workloadAPI) published(ctx context.Context) (bool, error) {
	var service corev1.Service
	if err := api.get(ctx, "/api/v1/namespaces/kube-system/services/kube-dns", &service); err != nil {
		if errors.Is(err, errNotFound) {
			return false, nil
		}
		return false, ErrUnavailable
	}
	if service.Kind != "Service" || service.APIVersion != "v1" || service.Namespace != metav1.NamespaceSystem || service.Name != dnsService ||
		service.UID == "" || service.DeletionTimestamp != nil || service.Spec.ClusterIP == "" || service.Spec.ClusterIP == corev1.ClusterIPNone {
		return false, nil
	}
	var list discoveryv1.EndpointSliceList
	if api.get(ctx, dnsSlices, &list) != nil || list.Kind != "EndpointSliceList" || list.APIVersion != discoveryv1.SchemeGroupVersion.String() ||
		!completeList(list.ListMeta) || list.Items == nil {
		return false, ErrUnavailable
	}
	for i := range list.Items {
		slice := &list.Items[i]
		if !metav1.IsControlledBy(slice, &service) || slice.Namespace != metav1.NamespaceSystem || slice.Labels[discoveryv1.LabelServiceName] != dnsService || slice.DeletionTimestamp != nil {
			continue
		}
		for _, ep := range slice.Endpoints {
			if ep.Conditions.Ready != nil && *ep.Conditions.Ready && len(ep.Addresses) > 0 && ep.Addresses[0] != "" &&
				(ep.Conditions.Terminating == nil || !*ep.Conditions.Terminating) {
				return true, nil
			}
		}
	}
	return false, nil
}

// Pod labels are diagnostic hints only, never proof of availability.
func (api *workloadAPI) imageBlocked(ctx context.Context) (bool, error) {
	var list corev1.PodList
	if api.get(ctx, dnsPods, &list) != nil || list.Kind != "PodList" || list.APIVersion != "v1" || !completeList(list.ListMeta) || list.Items == nil {
		return false, ErrUnavailable
	}
	for i := range list.Items {
		pod := &list.Items[i]
		if pod.Namespace != metav1.NamespaceSystem || pod.Labels["k8s-app"] != dnsService || pod.DeletionTimestamp != nil {
			continue
		}
		for _, cs := range pod.Status.ContainerStatuses {
			if w := cs.State.Waiting; w != nil {
				switch w.Reason {
				case "ErrImageNeverPull", "ErrImagePull", "ImagePullBackOff":
					return true, nil
				}
			}
		}
	}
	return false, nil
}
