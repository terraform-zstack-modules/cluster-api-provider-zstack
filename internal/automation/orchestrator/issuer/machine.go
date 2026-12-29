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

package issuer

import (
	"context"

	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	g "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

const machineKind = "Machine"

func (q *publication) machine(ctx context.Context, z *infra.ZStackMachine) []g.Permit {
	mref := meta.GetControllerOf(z)
	record, err := vm.ReadCreateRecord(z)
	op := record.Intent.Operation
	b := op.Binding
	if err != nil || mref == nil || mref.Kind != machineKind || b.ClusterUID != string(q.owner.UID) || z.DeletionTimestamp != nil ||
		b.MachineUID != string(mref.UID) || op.Check(q.config.Site.Scope, c.Create) != c.NoFailure || record.Intent.FixedIP != "" || record.Parameters != z.Spec.MachineParameters || record.ConnectionSecret != q.grant.Credential {
		return nil
	}
	var machine capi.Machine
	key := client.ObjectKey{Namespace: z.Namespace, Name: mref.Name}
	if q.store.Reader.Get(ctx, key, &machine) != nil || machine.UID != mref.UID || machine.DeletionTimestamp != nil {
		return nil
	}
	bound, err := q.store.CheckMachine(ctx, &q.owner, &q.cluster, &machine, z)
	if err != nil {
		return nil
	}
	target := identity.BindingTarget{Key: client.ObjectKeyFromObject(z), InfrastructureUID: z.UID, MachineUID: machine.UID, ClusterUID: q.owner.UID, Scope: b.Scope}
	store := identity.BindingStore{Reader: q.store.Reader, Authorize: q.store.Authorize}
	var result []g.Permit
	err = store.WithCreateBinding(bound, target, op, func(ctx context.Context, _ c.Operation) error {
		if _, e := q.store.CurrentProjection(ctx, q.record.Revision); e != nil {
			return e
		}
		pool, valid := q.lineage(ctx, &machine)
		if !valid {
			return g.ErrDenied
		}
		result = q.commands(ctx, z, &machine, record)
		for i := range result {
			result[i].MachineInfrastructureUID = string(z.UID)
			result[i].PoolUID = pool
		}
		return nil
	})
	if err != nil {
		return nil
	}
	return result
}

func (q *publication) commands(ctx context.Context, z *infra.ZStackMachine, m *capi.Machine, r vm.CreateRecord) []g.Permit {
	op := r.Intent.Operation
	t := g.Target{RequestUID: string(q.record.Target.UID), InfrastructureUID: string(q.cluster.UID), Action: g.ReadOriginal, ReadOf: g.CreateVM, Create: op, OperationID: op.ID}
	list := []g.Permit{q.permit(g.Command{Target: t})}
	if r.State == vm.Claimed && op.Binding.Scope.Platform == c.ZSvirt {
		job := t
		job.TaskID = op.ID
		list = append(list, q.permit(g.Command{Target: job}))
	}
	if z.Spec.ProviderID != "" || z.Status.VMUUID != "" || m.Spec.ProviderID != "" {
		return list
	}
	if z.Status.Operation != nil && z.Status.Operation.TaskID != "" {
		return list
	}
	create, err := q.create(ctx, m, r, t)
	if err != nil {
		return list
	}
	return append(list, create)
}

// The CABPK Secret is only read through the complete pinned owner chain. A
// Claimed command is reconstructed from that exact Secret revision, never
// from a manager-supplied digest or data copied into a ConfigMap.
func (q *publication) create(ctx context.Context, m *capi.Machine, r vm.CreateRecord, t g.Target) (g.Permit, error) {
	name := m.Spec.Bootstrap.DataSecretName
	if name == nil || *name == q.grant.Credential || *name == q.grant.CA {
		return g.Permit{}, g.ErrDenied
	}
	src := vm.BootstrapSource{Reader: q.store.Reader, Issuer: func(_ context.Context, v vm.BootstrapVersion) (*vm.BootstrapDeadline, error) {
		if r.State == vm.Claimed && r.Delivery != (vm.DeliveryVersion{SecretUID: v.SecretUID, ResourceVersion: v.ResourceVersion, Channel: vm.UserData}) {
			return nil, g.ErrDenied
		}
		return nil, nil
	}}
	caps := c.Capabilities{Scope: q.config.Site.Scope, MaxBootstrapBytes: q.grant.Evidence.MaxBootstrapBytes, Permissions: map[c.Permission]c.Decision{c.BootstrapDeliver: c.Allowed}, BootstrapDelivery: c.Allowed}
	var result g.Permit
	t.Action, t.ReadOf = g.CreateVM, ""
	err := src.WithBootstrap(ctx, t.Create, client.ObjectKeyFromObject(m), caps, func(data c.Bootstrap, _ vm.BootstrapValidity) {
		v := r.Parameters
		req := c.CreateRequest{Operation: t.Create, Name: m.Name, ImageID: v.ImageID, NetworkID: v.NetworkID, OfferingID: v.OfferingID, CPU: int(v.CPU), MemoryBytes: v.MemoryBytes, RootDiskGiB: v.RootDiskGiB, Bootstrap: data}
		cmd := g.CreateCommand(t, req)
		defer clear(cmd.Bootstrap)
		result = q.permit(cmd)
	})
	return result, err
}

func (q *publication) lineage(ctx context.Context, m *capi.Machine) (string, bool) {
	ref := meta.GetControllerOf(m)
	if ref == nil || ref.UID == "" || m.Spec.ClusterName != q.owner.Name {
		return "", false
	}
	if ref.Kind == "KubeadmControlPlane" {
		return "", ref.Name == q.owner.Spec.ControlPlaneRef.Name && q.record.Objects["KubeadmControlPlane/"+ref.Name] == ref.UID
	}
	if ref.Kind != "MachineSet" {
		return "", false
	}
	var ms capi.MachineSet
	if q.store.Reader.Get(ctx, client.ObjectKey{Namespace: m.Namespace, Name: ref.Name}, &ms) != nil || ms.UID != ref.UID || ms.Spec.ClusterName != q.owner.Name {
		return "", false
	}
	owner := meta.GetControllerOf(&ms)
	if owner == nil || owner.Kind != "MachineDeployment" || owner.UID == "" || owner.Name != q.owner.Name+"-workers" || q.record.Objects["MachineDeployment/"+owner.Name] != owner.UID {
		return "", false
	}
	return string(owner.UID), true
}
