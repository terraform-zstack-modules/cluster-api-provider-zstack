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

package pool

import (
	"context"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/registration"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	d "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
)

// Reconciler is configured by the management process. Actor is the dedicated,
// namespaced scale service account. Never borrow the ledger writer's identity.
type Reconciler struct {
	Registration            reg.Reconciler
	LedgerUID               types.UID
	Actor                   client.Client
	Principal, PrincipalUID string
	Inspect                 Inspect
}

func (r Reconciler) Reconcile(ctx context.Context, ref approval.Target) (Result, error) {
	a := &r.Registration.Resolver
	if r.LedgerUID == "" || r.Actor == nil || r.Inspect == nil || a.Reader == nil || a.Writer == nil || r.PrincipalUID == "" ||
		!strings.HasPrefix(r.Principal, "system:serviceaccount:"+ref.Key.Namespace+":") {
		return Result{}, ErrDenied
	}
	h, err := r.Registration.ReadOriginal(ctx, ref)
	if err != nil {
		return Result{}, err
	}
	p, err := a.Prepare(ctx, ref)
	if err != nil {
		return Result{}, err
	}
	op, err := r.authorize(p, h)
	if err != nil || !op.check(ctx) {
		return Result{}, ErrDenied
	}
	return op.reconcile(ctx)
}

func (r Reconciler) authorize(p *approval.Plan, h reg.History) (run, error) {
	ref := p.Target
	k := ref.Key
	capacity := p.Approvals.WorkerCapacity
	pool := h.Objects["MachineDeployment/"+k.Name+"-workers"]
	if h.Original.Workers.Replicas < 1 || h.Target != ref || h.Binding != p.Grant.Binding || h.Principal != p.Approvals.Principal || h.PrincipalUID != p.Approvals.PrincipalUID ||
		h.Revision == "" || h.ClusterUID == "" || h.InfrastructureUID == "" || h.Objects["Cluster/"+k.Name] != h.ClusterUID ||
		h.Objects["ZStackCluster/"+k.Name] != h.InfrastructureUID || pool == "" || capacity < 1 || p.Request.Workers.Replicas != capacity || p.Generation < 1 {
		return run{}, ErrDenied
	}
	until := h.Until
	if p.Approvals.ValidUntil.Before(until) {
		until = p.Approvals.ValidUntil
	}
	g := d.ResizeGrant{Namespace: k.Namespace, Name: k.Name, ClusterUID: h.ClusterUID, InfrastructureUID: h.InfrastructureUID,
		PoolUID: pool, Principal: r.Principal, PrincipalUID: r.PrincipalUID, WorkerCapacity: capacity, ValidUntil: until}
	a := &r.Registration.Resolver
	return run{
		ledger: ledger{a.Reader, a.Writer, a.SystemNamespace, r.LedgerUID}, actor: r.Actor, grant: g, initial: h.Original.Workers.Replicas, want: capacity, generation: p.Generation,
		owner:   Subject{ref, h.ClusterUID, h.InfrastructureUID, pool, c.Scope{Namespace: k.Namespace, ConnectionID: h.Binding.ConnectionID, Project: p.Request.Project, Platform: c.Platform(p.Request.Platform)}},
		inspect: r.Inspect,
		check: func(ctx context.Context) bool {
			return r.Registration.CurrentPublication(ctx, string(ref.UID), h.Revision) && a.CheckCurrent(ctx, p) == nil && time.Now().Before(until)
		},
		confirm: func(ctx context.Context) error { return a.ConfirmShrink(ctx, ref, p.Generation, capacity) },
	}, nil
}
