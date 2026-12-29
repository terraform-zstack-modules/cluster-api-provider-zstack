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

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"time"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/hostverify"
	nv "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/nodeverify"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

type joined struct {
	Machine, Infrastructure, Node types.UID
	ProviderID, Boot              string
}
type snapshot struct {
	Request, Cluster, Infra, System types.UID
	Nodes                           map[string]joined
	Token                           token
}

func (s site) member(ctx context.Context, o *origin, m *capi.Machine, row gateway.Evidence, node *core.Node) bool {
	var z infra.ZStackMachine
	key := client.ObjectKey{Namespace: m.Namespace, Name: m.Spec.InfrastructureRef.Name}
	if s.api.Get(ctx, key, &z) != nil || string(z.UID) != row.MachineInfrastructureUID || z.DeletionTimestamp != nil ||
		z.Annotations[infra.NodeUIDAnnotation] != string(node.UID) || !meta.IsControlledBy(&z, m) ||
		z.Spec.ProviderID != m.Spec.ProviderID {
		return false
	}
	r, e := vm.ReadCreateRecord(&z)
	b := row.Create.Binding
	if e != nil || r.State != vm.Claimed || r.Intent.Operation != row.Create || !r.Delivery.Valid() ||
		row.Site != s.Enrollment.Site || row.NetworkID != s.Enrollment.NetworkID || row.ImageID != s.Enrollment.ImageID ||
		row.Retirement != nil || row.InfrastructureUID != string(o.z.UID) || b.ClusterUID != string(o.owner.UID) ||
		b.Scope != row.Site.Scope || m.Spec.ProviderID != identity.ProviderID(b) ||
		!hostverify.Completed(row.Create, c.NewReceipt(row.Outcome, row.TaskID, c.NoFailure)) {
		return false
	}
	_, err := o.store.CheckMachine(o.scoped, &o.owner, &o.z, m, &z)
	return err == nil
}

func (s site) nodes(ctx context.Context, o *origin, k client.Client) (snapshot, time.Time, error) {
	h := o.history
	n := int(h.Original.Workers.Replicas) + 1
	ns := client.InNamespace(o.owner.Namespace)
	var workers capi.MachineList
	var nodes core.NodeList
	var cp time.Time
	out := snapshot{Request: h.Target.UID, Cluster: h.ClusterUID, Infra: h.InfrastructureUID, System: o.pin.SystemUID,
		Nodes: map[string]joined{}}
	rows, e := s.evidence(ctx, h.Target)
	if n < 2 || e != nil || len(rows) != n || s.api.List(ctx, &workers, ns) != nil || workers.Continue != "" ||
		k.List(ctx, &nodes) != nil || nodes.Continue != "" || len(nodes.Items) != n {
		return out, cp, errDenied
	}
	lookup := map[string]gateway.Evidence{}
	for _, row := range rows {
		lookup[row.Create.Binding.MachineUID] = row
	}
	hits := 0
	for j := range workers.Items {
		m := &workers.Items[j]
		if m.Spec.ClusterName != o.owner.Name {
			continue
		}
		row, ok := lookup[string(m.UID)]
		name := m.Status.NodeRef.Name
		node := findNode(nodes.Items, name)
		if !ok || name != "node-"+row.Create.Binding.VMUUID || node == nil || m.DeletionTimestamp != nil ||
			!wire.ValidBoot(node.Status.NodeInfo.BootID) || node.Spec.ProviderID != m.Spec.ProviderID ||
			!s.member(ctx, o, m, row, node) || !nv.FreshLease(ctx, k, node) || !ready(node) {
			return out, cp, errDenied
		}
		if _, ok := m.Labels[capi.MachineControlPlaneLabel]; ok {
			if !cp.IsZero() || row.PoolUID != "" || !controlPlane(m, o.pin.KCPUID) {
				return out, cp, errDenied
			}
			cp = node.CreationTimestamp.Time
		} else if !s.pool(ctx, o, m, row.PoolUID) {
			return out, cp, errDenied
		}
		hits++
		out.Nodes[name] = joined{m.UID, types.UID(row.MachineInfrastructureUID), node.UID,
			node.Spec.ProviderID, node.Status.NodeInfo.BootID}
	}
	if hits != n || len(out.Nodes) != n || cp.IsZero() {
		return out, cp, errDenied
	}
	return out, cp, nil
}

func findNode(nodes []core.Node, name string) *core.Node {
	for j := range nodes {
		if nodes[j].Name == name {
			return &nodes[j]
		}
	}
	return nil
}

func (s site) pool(ctx context.Context, o *origin, m *capi.Machine, uid string) bool {
	name := o.owner.Name + "-workers"
	ref := meta.GetControllerOf(m)
	if uid == "" || uid != string(o.history.Objects["MachineDeployment/"+name]) || ref == nil || ref.Kind != "MachineSet" {
		return false
	}
	var set capi.MachineSet
	var pool capi.MachineDeployment
	return s.api.Get(ctx, client.ObjectKey{Namespace: m.Namespace, Name: ref.Name}, &set) == nil &&
		set.UID == ref.UID && set.DeletionTimestamp == nil &&
		s.api.Get(ctx, client.ObjectKey{Namespace: m.Namespace, Name: name}, &pool) == nil &&
		string(pool.UID) == uid && pool.DeletionTimestamp == nil &&
		meta.IsControlledBy(&set, &pool) && pool.Spec.ClusterName == o.owner.Name && set.Spec.ClusterName == o.owner.Name
}

func ready(n *core.Node) bool {
	if n.UID == "" || n.DeletionTimestamp != nil {
		return false
	}
	for _, condition := range n.Status.Conditions {
		if condition.Type == core.NodeReady {
			return condition.Status == core.ConditionTrue
		}
	}
	return false
}

func (s site) snapshot(ctx context.Context, o *origin, k client.Client,
	h *http.Client, host string) (snapshot, string, error) {
	var ns core.Namespace
	if k.Get(ctx, client.ObjectKey{Name: system}, &ns) != nil || ns.UID != o.pin.SystemUID ||
		ns.DeletionTimestamp != nil ||
		ns.CreationTimestamp.Before(&o.owner.CreationTimestamp) {
		return snapshot{}, "", errDenied
	}
	a, cp, e := s.nodes(ctx, o, k)
	if e != nil {
		return snapshot{}, "", errDenied
	}
	list, e := inventory(ctx, h, host)
	if e != nil || len(list) > 1 {
		return snapshot{}, "", errDenied
	}
	current, e := s.original(ctx, o.history.Target)
	if e != nil || !reflect.DeepEqual(o.history, current.history) || !reflect.DeepEqual(o.pin, current.pin) {
		return snapshot{}, "", errDenied
	}
	if len(list) == 0 {
		return a, "", nil
	}
	a.Token, e = identify(list[0], ns.CreationTimestamp.Time, cp)
	return a, list[0].Name, e
}

func (s site) once(ctx context.Context, o *origin, cfg *rest.Config) error {
	var first snapshot
	var name string
	key := sum([]byte(o.history.Target.UID))
	err := loan(ctx, cfg, "", func(k client.Client, h *http.Client) error {
		var e error
		first, name, e = s.snapshot(ctx, o, k, h, cfg.Host)
		return e
	})
	if err != nil {
		return errDenied
	}
	raw, err := json.Marshal(first)
	if err != nil {
		return errDenied
	}
	proof := sum(raw)
	if name != "" {
		if s.record(ctx, "observed-"+key, proof) != nil {
			return errDenied
		}
		select {
		case <-ctx.Done():
			return errDenied
		case <-time.After(12 * time.Second):
		}
		err = loan(ctx, cfg, name, func(k client.Client, h *http.Client) error {
			next, id, e := s.snapshot(ctx, o, k, h, cfg.Host)
			if e != nil || id != name || !reflect.DeepEqual(first, next) {
				return errDenied
			}
			if remove(ctx, h, cfg.Host, id, next.Token) != nil {
				return errDenied
			}
			left, e := inventory(ctx, h, cfg.Host)
			if e != nil || len(left) != 0 {
				return errDenied
			}
			return nil
		})
		if err != nil {
			return errDenied
		}
	}
	return s.record(ctx, "closed-"+key, proof)
}

func controlPlane(m *capi.Machine, uid types.UID) bool {
	ref := meta.GetControllerOf(m)
	return ref != nil && ref.Kind == "KubeadmControlPlane" && ref.UID == uid
}
