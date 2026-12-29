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

package orchestrator

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"

	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/frontend"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/workload"
	bundle "github.com/terraform-zstack-modules/cluster-api-provider-zstack/templates/addons/cni"
)

func (a Access) remember(ctx context.Context, b Binding, pin workload.AccessPin) error {
	if a.ProbeNamespace == "" || a.ProbeNamespace == b.Lease.Namespace || b.History.Target.UID == "" || b.Lease.RequestUID != b.History.Target.UID {
		return errChanged
	}
	key := client.ObjectKey{Namespace: a.ProbeNamespace, Name: fmt.Sprintf("workload-%x", sha256.Sum256([]byte(b.History.Target.UID)))}
	raw, err := json.Marshal(pin)
	if err != nil {
		return errChanged
	}
	expected := map[string]string{"identity": string(raw), "cluster": string(b.History.ClusterUID), "infra": string(b.History.InfrastructureUID)}
	var live core.ConfigMap
	err = a.API.Get(ctx, key, &live)
	if apierrors.IsNotFound(err) && b.Plan != nil {
		frozen := true
		cm := &core.ConfigMap{ObjectMeta: meta.ObjectMeta{Namespace: key.Namespace, Name: key.Name}, Immutable: &frozen, Data: expected}
		if err = a.API.Create(ctx, cm); err != nil && !apierrors.IsAlreadyExists(err) {
			return errChanged
		}
		err = a.API.Get(ctx, key, &live)
	}
	if err != nil || live.UID == "" || live.DeletionTimestamp != nil || live.Immutable == nil || !*live.Immutable || !maps.Equal(live.Data, expected) || len(live.BinaryData) > 0 {
		return errChanged
	}
	return nil
}

func (a Access) Workload(ctx context.Context, b Binding) (Workload, error) {
	var c capi.Cluster
	var z infra.ZStackCluster
	h := b.History
	if a.API == nil || a.API.Get(ctx, h.Target.Key, &c) != nil || c.UID != h.ClusterUID ||
		a.API.Get(ctx, h.Target.Key, &z) != nil || z.UID != h.InfrastructureUID {
		return Workload{}, errChanged
	}
	scoped, err := a.Store.CheckCluster(ctx, &c, &z)
	if err != nil {
		return Workload{}, errChanged
	}
	reader := workload.Reader{Management: a.API, Authorize: a.Store.AuthorizeWorkload}
	n := h.Original.Network
	if b.Plan == nil {
		var cm core.ConfigMap
		var prior workload.AccessPin
		key := client.ObjectKey{Namespace: a.ProbeNamespace, Name: fmt.Sprintf("workload-%x", sha256.Sum256([]byte(h.Target.UID)))}
		if a.API.Get(ctx, key, &cm) != nil || json.Unmarshal([]byte(cm.Data["identity"]), &prior) != nil || a.remember(ctx, b, prior) != nil {
			return Workload{}, errChanged
		}
		return a.Open(ctx, b, prior, bundle.Target{Server: "https://" + c.Spec.ControlPlaneEndpoint.String(), SystemUID: string(prior.SystemUID), NodeCIDR: n.NodeCIDR, PodCIDR: n.PodCIDR, ServiceCIDR: n.ServiceCIDR})
	}
	pin, err := reader.Discover(scoped, &c, &z, workload.AccessPin{KCPUID: h.Objects["KubeadmControlPlane/"+c.Spec.ControlPlaneRef.Name], ManagementUID: a.Management.SystemUID})
	if err != nil || a.remember(ctx, b, pin) != nil {
		return Workload{}, errChanged
	}
	n, t := b.Plan.Request.Network, b.Plan.Approvals.Network
	target := bundle.Target{Server: "https://" + c.Spec.ControlPlaneEndpoint.String(), SystemUID: string(pin.SystemUID),
		NodeCIDR: n.NodeCIDR, PodCIDR: n.PodCIDR, ServiceCIDR: n.ServiceCIDR, ManagementCIDR: t.ManagementCIDR,
		Routes: t.Routes, MeasuredPathMTU: t.MeasuredPathMTU, MTU: t.MTU, UDP4789Verified: t.UDP4789Verified}
	return a.Open(ctx, b, pin, target)
}

func (a Access) Original(reg registration.Reconciler) func(context.Context, lease.Lease) (frontend.Credentials, error) {
	return func(ctx context.Context, l lease.Lease) (frontend.Credentials, error) {
		ref := approval.Target{Key: client.ObjectKey{Namespace: l.Namespace, Name: l.Name}, UID: l.RequestUID}
		h, err := reg.ReadOriginal(ctx, ref)
		var c capi.Cluster
		var z infra.ZStackCluster
		if err != nil || h.ClusterUID != l.ClusterUID || h.InfrastructureUID != l.InfrastructureUID || h.Frontend != l.Frontend || h.Declaration != l.Declaration ||
			a.API.Get(ctx, ref.Key, &c) != nil || c.UID != h.ClusterUID || a.API.Get(ctx, ref.Key, &z) != nil || z.UID != h.InfrastructureUID {
			return frontend.Credentials{}, errChanged
		}
		scoped, err := a.Store.CheckCluster(ctx, &c, &z)
		if err != nil {
			return frontend.Credentials{}, errChanged
		}
		r := workload.Reader{Management: a.API, Authorize: a.Store.AuthorizeWorkload}
		cfg, err := r.ControlTLS(scoped, &c, &z, h.Objects["KubeadmControlPlane/"+c.Spec.ControlPlaneRef.Name])
		if err != nil {
			return frontend.Credentials{}, errChanged
		}
		return frontend.Credentials{Roots: cfg.RootCAs, Certificate: cfg.Certificates[0]}, nil
	}
}
