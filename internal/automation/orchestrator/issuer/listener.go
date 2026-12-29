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
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"time"

	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/frontend"
	g "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/hostverify"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/endpoint"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

func (q *publication) control(ctx context.Context, z *infra.ZStackMachine) (c.Operation, bool) {
	var m capi.Machine
	owner := meta.GetControllerOf(z)
	if owner == nil || owner.Kind != machineKind || q.store.Reader.Get(ctx, client.ObjectKey{Namespace: z.Namespace, Name: owner.Name}, &m) != nil || m.UID != owner.UID || m.Spec.ClusterName != q.owner.Name {
		return c.Operation{}, false
	}
	ref := meta.GetControllerOf(&m)
	if ref == nil || ref.Kind != "KubeadmControlPlane" || ref.Name != q.owner.Spec.ControlPlaneRef.Name || ref.UID == "" || ref.UID != q.record.Objects["KubeadmControlPlane/"+ref.Name] {
		return c.Operation{}, false
	}
	r, e := vm.ReadCreateRecord(z)
	scoped, err := q.store.CheckMachine(ctx, &q.owner, &q.cluster, &m, z)
	if err != nil || e != nil || r.State != vm.Claimed || !r.Delivery.Valid() || r.Parameters != z.Spec.MachineParameters || r.ConnectionSecret != q.grant.Credential {
		return c.Operation{}, false
	}
	store := identity.BindingStore{Reader: q.store.Reader, Authorize: q.store.Authorize}
	op, e := store.Read(scoped, identity.BindingTarget{Key: client.ObjectKeyFromObject(z), InfrastructureUID: z.UID, MachineUID: m.UID, ClusterUID: q.owner.UID, Scope: q.config.Site.Scope})
	return op, e == nil && op == r.Intent.Operation && z.Spec.ProviderID == identity.ProviderID(op.Binding)
}

func (q *publication) member(ctx context.Context, machines []infra.ZStackMachine, rows []g.Evidence, retiring bool) (endpoint.Projection, g.Permit, bool) {
	var op c.Operation
	if len(q.config.ListenerSHA256) != 64 {
		return endpoint.Projection{}, g.Permit{}, false
	}
	for i := range machines {
		if candidate, ok := q.control(ctx, &machines[i]); ok {
			if op != (c.Operation{}) {
				return endpoint.Projection{}, g.Permit{}, false
			}
			op = candidate
		}
	}
	for _, item := range rows {
		if item.Create == op && op.ID != "" && item.Site == q.config.Site && item.RequestUID == string(q.record.Target.UID) && item.InfrastructureUID == string(q.cluster.UID) && item.NetworkID == q.config.NetworkID && item.ImageID == q.config.ImageID && hostverify.Completed(op, c.NewReceipt(item.Outcome, item.TaskID, c.NoFailure)) {
			return q.delegate(item, retiring)
		}
	}
	return endpoint.Projection{}, g.Permit{}, false
}

func (q *publication) delegate(e g.Evidence, retiring bool) (endpoint.Projection, g.Permit, bool) {
	h := q.record
	l := lease.Lease{Frontend: h.Frontend, Namespace: h.Target.Key.Namespace, Name: h.Target.Key.Name, Binding: lease.Binding{RequestUID: h.Target.UID, ClusterUID: h.ClusterUID, InfrastructureUID: h.InfrastructureUID}, ReservationRevision: q.grant.Frontend.Revision}
	t := g.Target{Action: g.ReadOriginal, ReadOf: g.ResolveMember, RequestUID: e.RequestUID, InfrastructureUID: e.InfrastructureUID, OperationID: e.Create.ID, Create: e.Create, TaskID: e.TaskID}
	cmd := g.Command{Target: t, Member: &g.MemberQuery{Outcome: e.Outcome}}
	row := endpoint.Projection{FreshUntil: q.auth.ValidUntil, ClientSHA256: q.config.ListenerSHA256, Create: e.Create, Binding: l.Binding}
	if e.Inventory == nil {
		return row, q.permit(cmd), true
	}
	if e.Inventory.Member.Binding != e.Create.Binding || e.ObservedAt.IsZero() || e.ObservedAt.After(time.Now()) {
		return endpoint.Projection{}, g.Permit{}, false
	}
	row.Network = e.Inventory.Network
	net := q.grant.Reservation
	v := cloud.Grant{Target: l.Target(), ValidUntil: h.Until, ManagementCIDR: net.ManagementCIDR, NodeCIDR: net.NodeCIDR, PodCIDR: net.PodCIDR, ServiceCIDR: net.ServiceCIDR, Reserved: q.grant.Frontend.Reserved, IPSAN: q.grant.Frontend.IPSAN, Exclusive: net.Exclusive, ManagementRoute: q.grant.Frontend.ExternalManagement, NodeReturnRoute: q.grant.Frontend.NodeReturnRoute, HealthRoute: q.grant.Frontend.HealthRoute, DelegateMembers: true}
	if retiring {
		v.Plan.Old = e.Inventory.Member
		cmd.Member.Old = v.Plan.Old
	} else {
		v.Plan.New = e.Inventory.Member
	}
	raw, _ := json.Marshal(v.Plan)
	v.Plan.ID = fmt.Sprintf("%x", sha256.Sum256(raw))
	raw, _ = json.Marshal(v)
	v.GrantID = fmt.Sprintf("%x", sha256.Sum256(raw))
	if v.ValidateDelegation(l.Target(), row.Network) != c.NoFailure {
		return endpoint.Projection{}, g.Permit{}, false
	}
	row.Delegation = &frontend.Delegation{Binding: l.Binding, AccountUUID: l.AccountUUID, ReservationRevision: l.ReservationRevision, Retiring: retiring, Grant: v}
	return row, q.permit(cmd), true
}
