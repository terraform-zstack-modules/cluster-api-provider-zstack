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

// Package lifecycle joins original management receipts and live Gateway reads.
// It never infers disappearance from an empty platform query.
package lifecycle

import (
	"context"
	"slices"
	"strings"
	"time"

	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	g "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/hostverify"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/compute"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/endpoint"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/guest"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/pool"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/registration"
	r "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/retirement"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
)

const machineKind = "Machine"

type Controller struct {
	API                                          client.Client
	Router                                       compute.Router
	Guest                                        *guest.Controller
	Endpoint                                     endpoint.Controller
	Registration                                 reg.Reconciler
	Addresses                                    lease.Manager
	Policy                                       client.ObjectKey
	ResizeUID, PolicyUID, EvidenceUID, CancelUID types.UID
	Site                                         g.Site
	Owner                                        webhook.RequestOwner
	ProbeJournal                                 string
	DrainConfig                                  func(context.Context, lease.Lease, reg.History, types.UID) (*rest.Config, error)
}

type original struct {
	g.Evidence
	never     bool
	needsSeal bool
	machine   *capi.Machine
	z         *infra.ZStackMachine
}

func (o original) original() r.Original {
	return r.Original{Create: o.Create, InfrastructureUID: types.UID(o.MachineInfrastructureUID), Task: o.TaskID, ImageID: o.ImageID}
}
func (o original) member() pool.Member {
	return pool.Member{MachineUID: types.UID(o.Create.Binding.MachineUID), VMUUID: o.Create.Binding.VMUUID, RootVolumeUUID: o.RootUUID}
}
func (o original) receipt() c.Receipt { return c.NewReceipt(o.Outcome, o.TaskID, c.NoFailure) }
func (o original) valid(b lease.Binding, h reg.History) bool {
	op := o.Create
	return o.InfrastructureUID == string(b.InfrastructureUID) && o.ImageID != "" && o.NetworkID == h.Frontend.NetworkID && op.Binding.ClusterUID == string(b.ClusterUID) && op.Check(o.Site.Scope, c.Create) == c.NoFailure && o.MachineInfrastructureUID != "" && o.RootUUID != "" && o.RootUUID != op.Binding.VMUUID && hostverify.Completed(op, o.receipt()) && (o.PoolUID == "" || o.PoolUID == string(h.Objects["MachineDeployment/"+h.Target.Key.Name+"-workers"]))
}

func (a Controller) originals(ctx context.Context, b lease.Binding, h reg.History, journal *g.Store) ([]original, error) {
	ns := a.Site.Scope.Namespace
	if a.API == nil || b.RequestUID == "" || a.Policy.Namespace == "" || a.Policy.Namespace == ns {
		return nil, r.ErrDenied
	}
	records, err := g.ReadEvidence(ctx, a.API, client.ObjectKey{Namespace: a.Policy.Namespace, Name: g.EvidenceName}, a.EvidenceUID)
	if err != nil {
		return nil, r.ErrDenied
	}
	var machines capi.MachineList
	var zs infra.ZStackMachineList
	if a.API.List(ctx, &machines, client.InNamespace(ns)) != nil || machines.Continue != "" || a.API.List(ctx, &zs, client.InNamespace(ns)) != nil || zs.Continue != "" {
		return nil, r.ErrDenied
	}
	var out []original
	seen := map[string]bool{}
	for _, e := range records {
		if e.RequestUID != string(b.RequestUID) {
			if b.ClusterUID != "" && e.Create.Binding.ClusterUID == string(b.ClusterUID) {
				return nil, r.ErrDenied
			}
			continue
		}
		o := original{Evidence: e}
		if e.Site == a.Site && e.InfrastructureUID == string(b.InfrastructureUID) && e.NetworkID == h.Frontend.NetworkID && (e.Outcome == c.Unknown || e.Outcome == c.Accepted || e.RootUUID == "" || e.TagUUID == "") {
			if a.Router.RecoverCreation(ctx, b, e) != nil {
				return nil, r.ErrUnknown
			}
			return nil, r.ErrUnknown
		}
		if e.Site != a.Site || !o.valid(b, h) {
			return nil, r.ErrUnknown
		}
		for _, id := range []string{e.MachineInfrastructureUID, e.Create.Binding.MachineUID, e.Create.ID, e.RootUUID, e.Create.Binding.VMUUID} {
			if id == "" || seen[id] {
				return nil, r.ErrDenied
			}
			seen[id] = true
		}
		out = append(out, o)
	}
	if !a.pending(ctx, b, h, zs.Items, &out, seen, journal) {
		return nil, r.ErrUnknown
	}
	if !link(out, h, machines.Items, zs.Items) {
		return nil, r.ErrUnknown
	}
	slices.SortFunc(out, func(x, y original) int { return strings.Compare(x.Create.ID, y.Create.ID) })
	return out, nil
}

func link(rows []original, h reg.History, machines []capi.Machine, zs []infra.ZStackMachine) bool {
	byMachine := map[string]*original{}
	byInfra := map[string]*original{}
	for i := range rows {
		v := &rows[i]
		byMachine[v.Create.Binding.MachineUID] = v
		byInfra[v.MachineInfrastructureUID] = v
	}
	for i := range machines {
		m := &machines[i]
		o := byMachine[string(m.UID)]
		if o == nil {
			if m.Spec.ClusterName == h.Target.Key.Name {
				return false
			}
			continue
		}
		if m.Spec.ClusterName != h.Target.Key.Name || m.Namespace != h.Target.Key.Namespace {
			return false
		}
		o.machine = m
	}
	for i := range zs {
		z := &zs[i]
		o := byInfra[string(z.UID)]
		controller := meta.GetControllerOf(z)
		if o == nil {
			record, _ := vm.ReadCreateRecord(z)
			if (controller != nil && byMachine[string(controller.UID)] != nil) || z.Labels[capi.ClusterNameLabel] == h.Target.Key.Name || (h.ClusterUID != "" && record.Intent.Operation.Binding.ClusterUID == string(h.ClusterUID)) {
				return false
			}
			continue
		}
		if o.never || o.needsSeal {
			continue
		}
		if controller == nil || controller.Kind != machineKind || string(controller.UID) != o.Create.Binding.MachineUID {
			return false
		}
		record, err := vm.ReadCreateRecord(z)
		if err != nil || record.State != vm.Claimed || record.Intent.Operation != o.Create || record.Parameters != z.Spec.MachineParameters || record.Parameters.NetworkID != o.NetworkID || record.Parameters.ImageID != o.ImageID || z.Spec.ProviderID != identity.ProviderID(o.Create.Binding) {
			return false
		}
		o.z = z
	}
	return true
}

func (a Controller) Inspect(ctx context.Context, q pool.Query, prior []pool.Member) (pool.Inventory, error) {
	req, md, h, err := a.forPool(ctx, q)
	if err != nil {
		return pool.Inventory{}, err
	}
	b := lease.Binding{RequestUID: q.Target.UID, ClusterUID: q.ClusterUID, InfrastructureUID: q.InfrastructureUID}
	rows, err := a.originals(ctx, b, h, nil)
	if err != nil {
		return pool.Inventory{}, pool.ErrEvidence
	}
	out := pool.Inventory{Query: q}
	for _, o := range rows {
		if o.never {
			return pool.Inventory{}, pool.ErrEvidence
		}
		if o.PoolUID == "" {
			continue
		}
		member := o.member()
		if o.machine != nil || o.z != nil {
			if !o.active(q.PoolUID) || o.Retirement != nil {
				return pool.Inventory{}, pool.ErrEvidence
			}
			v, e := a.Router.Inventory(ctx, b, o.Evidence)
			if e != nil || v.State != c.Present {
				return pool.Inventory{}, pool.ErrEvidence
			}
			out.Active = append(out.Active, member)
			continue
		}
		if o.Retirement == nil {
			return pool.Inventory{}, pool.ErrEvidence
		}
		v, e := a.Router.Confirm(ctx, b, a.Site.AccountUUID, o.NetworkID, o.original(), *o.Retirement)
		if e != nil || v.RootVolumeUUID != member.RootVolumeUUID {
			return pool.Inventory{}, pool.ErrEvidence
		}
		if slices.Contains(prior, member) {
			out.Retired = append(out.Retired, pool.Released{Member: member, MachineGone: true, VM: v.State, Root: v.State})
		}
	}
	if md.Spec.Replicas != nil && *md.Spec.Replicas > req.Spec.WorkerReplicas {
		if int64(len(out.Active)) != int64(*md.Spec.Replicas) || a.install(ctx, q, rows) != nil {
			return pool.Inventory{}, pool.ErrEvidence
		}
	}
	out.ObservedAt = time.Now()
	return out, nil
}

func (o original) active(poolUID types.UID) bool {
	m, z := o.machine, o.z
	return o.PoolUID == string(poolUID) && m != nil && z != nil && m.DeletionTimestamp == nil && z.DeletionTimestamp == nil && m.Spec.InfrastructureRef.Name == z.Name && m.Spec.ProviderID == z.Spec.ProviderID
}

func (a Controller) forPool(ctx context.Context, q pool.Query) (infra.ZStackClusterRequest, capi.MachineDeployment, reg.History, error) {
	var req infra.ZStackClusterRequest
	var md capi.MachineDeployment
	key := q.Target.Key
	h, err := a.Registration.ReadOriginal(ctx, q.Target)
	if err != nil || q.Target.UID == "" || q.Scope != a.Site.Scope || q.PoolUID == "" || q.ClusterUID != h.ClusterUID || q.InfrastructureUID != h.InfrastructureUID || h.Objects["MachineDeployment/"+key.Name+"-workers"] != q.PoolUID || a.API.Get(ctx, key, &req) != nil || req.UID != q.Target.UID || req.Generation != q.Generation || req.DeletionTimestamp != nil || a.API.Get(ctx, client.ObjectKey{Namespace: key.Namespace, Name: key.Name + "-workers"}, &md) != nil || md.UID != q.PoolUID || md.ResourceVersion != q.ResourceVersion || md.DeletionTimestamp != nil {
		return req, md, h, pool.ErrEvidence
	}
	return req, md, h, nil
}

// An explicit, owner-checked Prepared decision under a live provisioning
// fence proves non-dispatch. Missing status or a missing claim never does.
func (a Controller) pending(ctx context.Context, b lease.Binding, h reg.History, zs []infra.ZStackMachine, out *[]original, seen map[string]bool, journal *g.Store) bool {
	for i := range zs {
		z := &zs[i]
		if seen[string(z.UID)] || b.ClusterUID == "" {
			continue
		}
		rec, err := vm.ReadCreateRecord(z)
		op := rec.Intent.Operation
		if err != nil || op.Binding.ClusterUID != string(b.ClusterUID) {
			continue
		}
		if op.Check(a.Site.Scope, c.Create) != c.NoFailure || seen[op.ID] || seen[op.Binding.MachineUID] || seen[op.Binding.VMUUID] {
			return false
		}
		needsSeal, ok := a.checkPending(ctx, b, h, z, rec, journal)
		if !ok {
			return false
		}
		*out = append(*out, original{never: !needsSeal, needsSeal: needsSeal, Evidence: g.Evidence{Site: a.Site, MachineInfrastructureUID: string(z.UID), Create: op, ImageID: z.Spec.ImageID, NetworkID: z.Spec.NetworkID}, z: z})
		seen[op.ID], seen[op.Binding.MachineUID], seen[op.Binding.VMUUID] = true, true, true
	}
	return true
}

func (a Controller) checkPending(ctx context.Context, b lease.Binding, h reg.History, z *infra.ZStackMachine, rec vm.CreateRecord, journal *g.Store) (needsSeal, ok bool) {
	op := rec.Intent.Operation
	candidate := journal != nil && sealCandidate(z, rec)
	if !unsubmitted(z, rec) && !candidate {
		return false, false
	}
	ref := meta.GetControllerOf(z)
	if ref == nil || ref.Kind != machineKind || string(ref.UID) != op.Binding.MachineUID {
		return false, false
	}
	var m capi.Machine
	var owner capi.Cluster
	var cluster infra.ZStackCluster
	if a.API.Get(ctx, client.ObjectKey{Namespace: z.Namespace, Name: ref.Name}, &m) != nil || m.UID != ref.UID || m.Spec.ProviderID != "" || a.API.Get(ctx, h.Target.Key, &owner) != nil || owner.UID != b.ClusterUID || a.API.Get(ctx, h.Target.Key, &cluster) != nil || cluster.UID != b.InfrastructureUID {
		return false, false
	}
	scoped, e := a.Router.Store.CheckMachine(ctx, &owner, &cluster, &m, z)
	if e != nil {
		return false, false
	}
	binding := identity.BindingStore{Reader: a.API, Authorize: a.Router.Store.Authorize}
	target := identity.BindingTarget{Key: client.ObjectKeyFromObject(z), MachineUID: m.UID, InfrastructureUID: z.UID, ClusterUID: b.ClusterUID, Scope: a.Site.Scope}
	current, e := binding.Read(scoped, target)
	if e != nil || current != op {
		return false, false
	}

	if candidate {
		if rec.ConnectionSecret != cluster.Spec.ConnectionSecret || !a.gatewayRoute(scoped, b, target, rec) {
			return false, false
		}
		needsSeal = rec.State == vm.Claimed || !journal.CreateFenced(ctx, a.Site, createTarget(b, op))
		if needsSeal && (z.DeletionTimestamp != nil || m.DeletionTimestamp != nil) {
			return false, false
		}
	}
	return needsSeal, true
}

// A dispatch tombstone can only exclude a write on this exact Gateway.
// In particular, a direct (legacy) compute route must never qualify.
func (a Controller) gatewayRoute(ctx context.Context, b lease.Binding, target identity.BindingTarget, rec vm.CreateRecord) bool {
	scope := a.Site.Scope
	route, err := a.Router.Store.ComputeRoute(ctx, identity.Request{
		Namespace: scope.Namespace, Platform: scope.Platform, Project: scope.Project, NetworkID: rec.Parameters.NetworkID,
		ConnectionSecret: client.ObjectKey{Namespace: scope.Namespace, Name: rec.ConnectionSecret}, Bound: &scope,
	})
	return err == nil && route.Machine == target && route.Scope == scope && route.RequestUID == string(b.RequestUID) &&
		route.ClusterUID == string(b.ClusterUID) && route.InfrastructureUID == string(b.InfrastructureUID) &&
		route.Account == a.Site.AccountUUID && route.ImageID == rec.Parameters.ImageID && route.NetworkID == rec.Parameters.NetworkID
}

func createTarget(b lease.Binding, op c.Operation) g.Target {
	return g.Target{RequestUID: string(b.RequestUID), InfrastructureUID: string(b.InfrastructureUID), Create: op, OperationID: op.ID, Action: g.CreateVM}
}

func unsubmitted(z *infra.ZStackMachine, rec vm.CreateRecord) bool {
	return rec.State == vm.Prepared && rec.Delivery == (vm.DeliveryVersion{}) && noCreateReceipt(z, rec)
}

// A local claim or rejection alone never proves non-dispatch. Legacy claims
// without a delivery version cannot be correlated to this Gateway operation.
func sealCandidate(z *infra.ZStackMachine, rec vm.CreateRecord) bool {
	return z.UID != "" && z.ResourceVersion != "" && noCreateReceipt(z, rec) &&
		(rec.State == vm.Claimed && rec.Delivery.Valid() || rec.State == vm.Rejected && rec.Delivery == (vm.DeliveryVersion{}))
}

func noCreateReceipt(z *infra.ZStackMachine, rec vm.CreateRecord) bool {
	_, pin := z.Annotations[infra.NodeUIDAnnotation]
	_, retire := z.Annotations[infra.RetireClaimAnnotation]
	status := z.Status.Operation
	ready := z.Status.Initialization.Provisioned
	return !pin && !retire && rec.Parameters == z.Spec.MachineParameters && z.Spec.ProviderID == "" && z.Status.VMUUID == "" && len(z.Status.Addresses) == 0 && (ready == nil || !*ready) && (status == nil || status.ID == rec.Intent.Operation.ID && status.Type == "Create" && status.TaskID == "" && (status.Phase == "Blocked" || status.Phase == "Rejected" || status.Phase == "Uncertain"))
}
