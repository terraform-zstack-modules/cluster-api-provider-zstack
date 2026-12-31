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

package guest

import (
	"context"
	"errors"
	"time"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/cni"
	g "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/hostverify"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	nv "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/nodeverify"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/compute"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/guest/policy"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/readiness"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/registration"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

var errDenied = errors.New("GuestEvidenceUnavailable")

type Controller struct {
	Subject                                                   policy.Subject
	API                                                       client.Client
	Router                                                    compute.Router
	Management                                                delivery.ManagementTarget
	Namespace                                                 string
	Site                                                      g.Site
	CleanupUID, MaintenanceUID, EvidenceUID, GuestEvidenceUID types.UID
	Workload                                                  func(context.Context, *approval.Plan, lease.Lease, registration.History) (cni.Plan, cni.Authority, error)
	Probe                                                     func(context.Context, *approval.Plan, lease.Lease, registration.History, time.Time, bool) (readiness.State, time.Time, error)
	Cancellation                                              func(context.Context, nv.Target) (bool, bool, error)
	Load                                                      func(context.Context, types.UID) (*approval.Plan, lease.Lease, registration.History, error)
}

type frame struct {
	Controller
	p      *approval.Plan
	l      lease.Lease
	h      registration.History
	m      capi.Machine
	z      infra.ZStackMachine
	record vm.CreateRecord
	e      g.Evidence
	t      nv.Target
	w      *cluster
}

func (r Controller) evidence(ctx context.Context, op c.Operation) (g.Evidence, error) {
	rows, err := g.ReadEvidence(ctx, r.API, client.ObjectKey{Namespace: r.Namespace, Name: g.EvidenceName}, r.EvidenceUID)
	var found g.Evidence
	if err != nil || op.Check(r.Site.Scope, c.Create) != c.NoFailure {
		return found, errDenied
	}
	for _, e := range rows {
		if e.Create != op {
			continue
		}
		if found.RequestUID != "" || e.Site != r.Site || e.RequestUID == "" || e.InfrastructureUID == "" || e.TagUUID == "" || !hostverify.Completed(op, c.NewReceipt(e.Outcome, e.TaskID, c.NoFailure)) {
			return g.Evidence{}, errDenied
		}
		found = e
	}
	if found.RequestUID == "" {
		return found, errDenied
	}
	return found, nil
}

func (f *frame) sameOrigin(e g.Evidence) bool {
	orig := f.e
	return e.Create == orig.Create && e.Site == orig.Site && e.RequestUID == orig.RequestUID && e.InfrastructureUID == orig.InfrastructureUID && e.MachineInfrastructureUID == orig.MachineInfrastructureUID && e.PoolUID == orig.PoolUID && e.TagUUID == orig.TagUUID && e.TagDigest == orig.TagDigest && e.TaskID == orig.TaskID && e.RootUUID == orig.RootUUID && e.ImageID == orig.ImageID && e.NetworkID == orig.NetworkID
}

func (f *frame) window(ctx context.Context) (policy.Window, error) {
	return f.Subject.ReadWindow(ctx, f.API, client.ObjectKey{Namespace: f.Namespace, Name: policy.EvidenceName}, f.GuestEvidenceUID, f.l.Binding, f.e.Create)
}

func (f *frame) scope(ctx context.Context) (context.Context, error) {
	var owner capi.Cluster
	var cluster infra.ZStackCluster
	var z infra.ZStackMachine
	var m capi.Machine
	key := f.h.Target.Key
	if f.API.Get(ctx, key, &owner) != nil || owner.UID != f.l.ClusterUID || f.API.Get(ctx, key, &cluster) != nil || cluster.UID != f.l.InfrastructureUID ||
		f.API.Get(ctx, client.ObjectKeyFromObject(&f.m), &m) != nil || m.UID != f.m.UID || m.DeletionTimestamp == nil != (f.m.DeletionTimestamp == nil) || identity.RetiringWorker(&m) != identity.RetiringWorker(&f.m) || m.Status.NodeRef.Name != f.m.Status.NodeRef.Name ||
		f.API.Get(ctx, f.t.Infrastructure, &z) != nil || z.UID != f.z.UID || (z.DeletionTimestamp == nil) != (f.z.DeletionTimestamp == nil) || !meta.IsControlledBy(&z, &m) || z.Spec.ProviderID != identity.ProviderID(f.e.Create.Binding) || z.Annotations[infra.NodeUIDAnnotation] != string(f.t.Subject.NodeUID) {
		return nil, errDenied
	}
	rec, err := vm.ReadCreateRecord(&z)
	if err != nil || rec != f.record {
		return nil, errDenied
	}
	return f.Router.Store.CheckMachine(ctx, &owner, &cluster, &m, &z)
}

func (f *frame) original(ctx context.Context, key client.ObjectKey) (vm.CreateRecord, error) {
	rec, err := vm.ReadCreateRecord(&f.z)
	op := rec.Intent.Operation
	mref := meta.GetControllerOf(&f.z)
	if err != nil || rec.State != vm.Claimed || !rec.Delivery.Valid() || rec.Parameters != f.z.Spec.MachineParameters || mref == nil || mref.Kind != "Machine" || string(mref.UID) != op.Binding.MachineUID ||
		f.API.Get(ctx, client.ObjectKey{Namespace: key.Namespace, Name: mref.Name}, &f.m) != nil || f.m.UID != mref.UID || f.m.Status.NodeRef.Name == "" || f.m.Spec.ClusterName != f.h.Target.Key.Name || f.m.Spec.InfrastructureRef.Name != key.Name {
		return vm.CreateRecord{}, errDenied
	}
	return rec, nil
}

func (r Controller) owns(h registration.History) bool {
	return h.Binding == r.Subject.Binding && h.Principal == r.Subject.Owner.Principal && h.PrincipalUID == r.Subject.Owner.PrincipalUID && h.PolicyUID == r.Subject.Owner.PolicyUID
}

func (r Controller) bind(ctx context.Context, p *approval.Plan, l lease.Lease, h registration.History, key client.ObjectKey) (*frame, error) {
	f := &frame{Controller: r, p: p, l: l, h: h}
	if !r.owns(h) ||
		r.API == nil || r.Load == nil || r.Workload == nil || h.Target.UID != l.RequestUID || h.ClusterUID != l.ClusterUID || h.InfrastructureUID != l.InfrastructureUID ||
		h.Frontend != l.Frontend || l.AccountUUID != r.Site.AccountUUID || key.Namespace != h.Target.Key.Namespace || p != nil && p.Target != h.Target ||
		r.API.Get(ctx, key, &f.z) != nil || f.z.UID == "" {
		return nil, errDenied
	}
	rec, err := f.original(ctx, key)
	if err != nil {
		return nil, errDenied
	}
	op := rec.Intent.Operation
	e, err := r.evidence(ctx, op)
	if err != nil || e.RequestUID != string(l.RequestUID) || e.MachineInfrastructureUID != string(f.z.UID) || e.InfrastructureUID != string(l.InfrastructureUID) || e.ImageID != rec.Parameters.ImageID || e.NetworkID != rec.Parameters.NetworkID || e.NetworkID != l.NetworkID {
		return nil, errDenied
	}
	f.e, f.record = e, rec
	d := vm.Delivery{Create: op, Version: rec.Delivery, NetworkID: e.NetworkID, ImageID: e.ImageID}
	f.t = nv.Target{Infrastructure: key, Subject: attestation.Subject{Delivery: d, MachineInfrastructureUID: f.z.UID, Account: r.Site.AccountUUID, TagUUID: e.TagUUID, NodeUID: types.UID(f.z.Annotations[infra.NodeUIDAnnotation])}}
	if _, err = f.scope(ctx); err != nil || f.t.Subject.NodeUID == "" {
		return nil, errDenied
	}
	if !f.selected() {
		return nil, errDenied
	}
	if w, e := f.window(ctx); e != nil || w.ApprovalID == h.ApprovalID || f.cancelling() && !w.AllowCancel {
		return nil, errDenied
	}
	return f, nil
}

func (f *frame) open(ctx context.Context, install bool) error {
	p, a, err := f.Workload(ctx, f.p, f.l, f.h)
	if err != nil || install && f.p == nil || p.ClusterUID != f.h.ClusterUID {
		clear(a.Key)
		return errDenied
	}
	w, err := connect(ctx, f.Management, p, a)
	if err != nil {
		clear(a.Key)
		return errDenied
	}
	f.w = w
	if !f.node(ctx) || install && (!f.live(ctx) || w.install(ctx) != nil) {
		w.close()
		return errDenied
	}
	return nil
}

func (f *frame) node(ctx context.Context) bool {
	var node core.Node
	if f.w == nil || f.w.api.Get(ctx, client.ObjectKey{Name: f.m.Status.NodeRef.Name}, &node) != nil ||
		node.UID != f.t.Subject.NodeUID || !nv.FreshLease(ctx, f.w.api, &node) || node.DeletionTimestamp != nil || node.Spec.ProviderID != f.z.Spec.ProviderID || node.Status.NodeInfo.BootID == "" ||
		f.t.Subject.BootID != "" && node.Status.NodeInfo.BootID != f.t.Subject.BootID {
		return false
	}
	if f.t.Subject.BootID == "" {
		f.t.Subject.BootID = node.Status.NodeInfo.BootID
	}
	return true
}

func (f *frame) live(ctx context.Context) bool {
	p, l, h, err := f.Load(ctx, f.l.RequestUID)
	if err != nil || l != f.l || h.Target != f.h.Target || h.Revision != f.h.Revision || (p == nil) != (f.p == nil) || p != nil && (p.Generation != f.p.Generation || !time.Now().Before(h.Until)) {
		return false
	}
	_, err = f.scope(ctx)
	return err == nil
}

// Only the deleting Worker may use the scale-down branch. A deleting
// infrastructure object can be checked against an existing pair, never
// collected anew. Whole-cluster cancellation has separate authorization.
func (f *frame) cancelling() bool { return f.p == nil || f.m.DeletionTimestamp != nil }
func (f *frame) retiring() bool {
	return f.m.DeletionTimestamp != nil && f.z.DeletionTimestamp == nil && identity.RetiringWorker(&f.m)
}
func (f *frame) selected() bool {
	if f.p == nil && (f.m.DeletionTimestamp == nil || f.z.DeletionTimestamp != nil) {
		return true
	}
	if f.m.DeletionTimestamp == nil {
		return f.z.DeletionTimestamp == nil
	}
	if _, cp := f.m.Labels[capi.MachineControlPlaneLabel]; cp {
		return false
	}
	pool := f.h.Objects["MachineDeployment/"+f.h.Target.Key.Name+"-workers"]
	return pool != "" && string(pool) == f.e.PoolUID && (identity.RetiringWorker(&f.m) || f.z.DeletionTimestamp != nil)
}
