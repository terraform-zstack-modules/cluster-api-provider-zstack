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
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"
	strict "sigs.k8s.io/json"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/cleanup"
	g "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	mt "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/maintenance"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/readiness"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/controller"
	svc "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

func (r Controller) ledger(ctx context.Context) (map[string]mt.Record, error) {
	var cm core.ConfigMap
	if r.API == nil || r.Namespace == "" || r.MaintenanceUID == "" || r.API.Get(ctx, client.ObjectKey{Namespace: r.Namespace, Name: mt.LedgerName}, &cm) != nil || cm.UID != r.MaintenanceUID || cm.DeletionTimestamp != nil || cm.ResourceVersion == "" || len(cm.BinaryData) > 0 {
		return nil, errDenied
	}
	out := map[string]mt.Record{}
	for k, raw := range cm.Data {
		var j mt.Record
		if extra, err := strict.UnmarshalStrict([]byte(raw), &j); err != nil || len(extra) > 0 || k == "" || k != j.Original.Subject.Delivery.Create.Binding.VMUUID || !j.Valid() {
			return nil, errDenied
		}
		out[k] = j
	}
	return out, nil
}

func (f *frame) machine() mt.Machine {
	_, cp := f.m.Labels[capi.MachineControlPlaneLabel]
	return mt.Machine{Original: f.t, RequestUID: f.e.RequestUID, InfrastructureUID: f.e.InfrastructureUID, SingleControlPlane: cp && f.h.Original.ControlPlane.Replicas == 1}
}

func (f *frame) permit(ctx context.Context, m mt.Machine) (mt.Permit, error) {
	w, err := f.window(ctx)
	e, proofErr := f.evidence(ctx, f.e.Create)
	if proofErr != nil || !f.sameOrigin(e) {
		return mt.Permit{}, errDenied
	}
	expected := f.machine()
	expected.Original.Subject.BootID = m.Original.Subject.BootID
	if err != nil || f.p == nil || m != expected || w.ApprovalID == f.h.ApprovalID || !f.live(ctx) || !f.closed(ctx) {
		return mt.Permit{}, errDenied
	}
	return mt.Permit{Window: mt.Window{Machine: m, ApprovalID: w.ApprovalID, StopID: w.StopID, StartID: w.StartID, Opens: w.Opens, Closes: w.Closes}, ValidUntil: w.ValidUntil,
		AllowStopStart: w.AllowStopStart, LoadProtected: w.LoadProtected, OriginalVerified: true, SessionsClosed: true}, nil
}

func (f *frame) verify(ctx context.Context, t g.Target) bool {
	w, err := f.window(ctx)
	if err != nil || f.p == nil || w.ApprovalID == f.h.ApprovalID || !f.live(ctx) {
		return false
	}
	rows, err := f.ledger(ctx)
	j := rows[f.e.Create.Binding.VMUUID]
	if err != nil || j.ApprovalID != w.ApprovalID || j.Machine != f.machine() || !w.Opens.Equal(j.Opens) || !w.Closes.Equal(j.Closes) || j.StopID != w.StopID || j.StartID != w.StartID {
		return false
	}
	expected := g.Target{RequestUID: f.e.RequestUID, InfrastructureUID: f.e.InfrastructureUID, Create: f.e.Create}
	switch j.Phase {
	case mt.Stopping:
		expected.Action, expected.OperationID = g.StopVM, w.StopID
	case mt.Starting:
		expected.Action, expected.OperationID = g.StartVM, w.StartID
	default:
		return false
	}
	if t.Action == g.ReadOriginal {
		expected.ReadOf, expected.Action = expected.Action, g.ReadOriginal
		return t == expected
	}
	return t == expected && w.AllowStopStart && w.LoadProtected && !time.Now().Before(w.Opens) && time.Now().Before(w.Closes)
}

func (f *frame) receipt(ctx context.Context, t g.Target) (mt.Receipt, error) {
	e, err := f.evidence(ctx, f.e.Create)
	if err != nil || !f.sameOrigin(e) || !f.closed(ctx) {
		return mt.Receipt{}, errDenied
	}
	q := e.Stop
	if t.Action == g.StartVM {
		q = e.Start
	}
	if q.Target != t || !q.Completed || !q.SessionRevoked || q.ObservedAt.IsZero() {
		return mt.Receipt{}, errDenied
	}
	out := mt.Receipt{Target: t, ObservedAt: q.ObservedAt, Completed: q.Completed, SessionRevoked: q.SessionRevoked, TaskID: q.TaskID, PowerState: q.PowerState}
	if f.machine().SingleControlPlane && t.Action == g.StopVM {
		out.InterruptionObserved = f.interrupted(ctx)
	}
	return out, nil
}

func signed(z *infra.ZStackMachine, j mt.Record) string {
	cond := meta.FindStatusCondition(z.Status.Conditions, "BootstrapCleanupComplete")
	digest := controller.CleanupReceipt(z.UID, j.Original.Subject.NodeUID, j.AfterAudit)
	if digest != "" && cond != nil && cond.ObservedGeneration == z.Generation && cond.Status == metav1.ConditionTrue && cond.Reason == vm.CleanupConfirmed && cond.Message == digest {
		return j.AfterAudit
	}
	return ""
}

func recovered(workers int32, s readiness.State) bool {
	return s.CleanupConfirmed && (workers > 1 && s.BusinessReady && s.Reason == svc.ProbePassed || workers == 1 && !s.BusinessReady && s.Reason == svc.ProbeDegraded)
}

func (f *frame) recovery(ctx context.Context, j mt.Record) (mt.Recovery, error) {
	if f.Probe == nil || f.p == nil || !powerHistory(j, f.e) || !f.node(ctx) || !j.MatchesRecovery(f.t) || !f.revoked(ctx) {
		return mt.Recovery{}, errDenied
	}
	withdrawn := controller.CleanupReceiptWithdrawn(&f.z, j.Original.Subject.NodeUID, j.AfterAudit)
	audit := signed(&f.z, j)
	passed := false
	var until time.Time
	if audit != "" {
		s, expiry, err := f.Probe(ctx, f.p, f.l, f.h, j.Running, false)
		until = expiry
		passed = err == nil && recovered(f.p.Request.Workers.Replicas, s)
	}
	return mt.Recovery{Window: j.Window, Current: f.t, ControllerAudit: audit, AuditWithdrawn: withdrawn, CredentialsRevoked: true, ProbePassed: passed, ProbeValidUntil: until, ObservedAt: time.Now()}, nil
}

func (f *frame) advance(ctx context.Context, j mt.Record) error {
	m := f.machine()
	if j.Phase != "" {
		m.Original.Subject.BootID = j.Original.Subject.BootID
		if m != j.Machine {
			return errDenied
		}
	}
	pub, err := f.publisher(ctx)
	if err != nil {
		return errDenied
	}
	gateway, err := f.Router.Maintenance(f.l.Binding, f.e.Site.AccountUUID, f.t.Subject.Delivery, f.verify)
	if err != nil {
		return errDenied
	}
	rec := mt.Reconciler{API: f.API, Namespace: f.Namespace, LedgerUID: f.MaintenanceUID, Gateway: gateway, Publisher: pub, Resolve: f.permit, Receipt: f.receipt, Recovery: f.recovery}
	_, err = rec.Reconcile(ctx, m)
	if cause := cleanup.Failure(err); cause != nil {
		return cause
	}
	if errors.Is(err, mt.ErrEvidence) || errors.Is(err, mt.ErrUnknown) || errors.Is(err, mt.ErrBusy) {
		return nil
	}
	return err
}

// PrepareRecovery runs outside the site gate after the new boot has
// been pinned. No probe is started for a stale boot, an unrevoked token,
// or an unrelated request. Resume independently verifies all evidence.
func (r Controller) PrepareRecovery(ctx context.Context, p *approval.Plan, l lease.Lease, h registration.History) (bool, error) {
	rows, err := r.ledger(ctx)
	if err != nil || p == nil {
		return false, errDenied
	}
	for _, j := range rows {
		if j.RequestUID != string(l.RequestUID) || j.Phase != mt.Checking || j.AfterAudit == "" {
			continue
		}
		f, err := r.bind(ctx, p, l, h, j.Original.Infrastructure)
		if err != nil || r.Probe == nil || !powerHistory(j, f.e) || !f.live(ctx) {
			return false, errDenied
		}
		if f.open(ctx, false) != nil {
			return false, errDenied
		}
		defer f.w.close()
		if !j.MatchesRecovery(f.t) || !f.revoked(ctx) {
			return false, errDenied
		}
		_, _, err = r.Probe(ctx, p, l, h, j.Running, true)
		return true, err
	}
	return false, nil
}

// Resume only follows existing power claims. No workload access is
// required to recover a single control plane while its API is offline.
func (r Controller) Resume(ctx context.Context, p *approval.Plan, l lease.Lease, h registration.History) (bool, error) {
	rows, err := r.ledger(ctx)
	if err != nil || p == nil {
		return false, errDenied
	}
	for _, j := range rows {
		if j.RequestUID != string(l.RequestUID) || j.Phase == mt.Complete {
			continue
		}
		if j.Phase != mt.Stopping && j.Phase != mt.Starting && j.Phase != mt.Checking {
			return true, errDenied
		}
		f, err := r.bind(ctx, p, l, h, j.Original.Infrastructure)
		if err != nil {
			return true, errDenied
		}
		f.t.Subject.BootID = j.Original.Subject.BootID
		if f.machine() != j.Machine {
			return true, errDenied
		}
		if j.Phase == mt.Checking {
			f.t.Subject.BootID = ""
			if f.open(ctx, false) != nil {
				return true, nil
			}
			defer f.w.close()
			if !j.MatchesRecovery(f.t) {
				return true, nil
			}
		}
		return true, f.advance(ctx, j)
	}
	return false, nil
}

func (r Controller) Maintain(ctx context.Context, p *approval.Plan, l lease.Lease, h registration.History) (bool, error) {
	rows, err := r.ledger(ctx)
	if err != nil || p == nil {
		return false, errDenied
	}
	for _, j := range rows {
		if j.Phase != mt.Complete {
			return false, nil
		}
	}
	var machines capi.MachineList
	if r.API.List(ctx, &machines, client.InNamespace(h.Target.Key.Namespace), client.MatchingLabels{capi.ClusterNameLabel: h.Target.Key.Name}) != nil || machines.Continue != "" {
		return false, errDenied
	}
	var next *frame
	var cp, workers int
	for i := range machines.Items {
		m := &machines.Items[i]
		if m.DeletionTimestamp != nil {
			return false, nil
		}
		f, err := r.bind(ctx, p, l, h, client.ObjectKey{Namespace: m.Namespace, Name: m.Spec.InfrastructureRef.Name})
		if err != nil || f.m.UID != m.UID {
			return false, errDenied
		}
		if _, ok := m.Labels[capi.MachineControlPlaneLabel]; ok {
			cp++
		} else {
			workers++
		}
		j, done := rows[f.e.Create.Binding.VMUUID]
		if !done {
			if next == nil {
				next = f
			}
			continue
		}
		f.t.Subject.BootID = j.Original.Subject.BootID
		// Complete is the journaled result of the original signed pair. Its
		// short-lived token and Machine condition need not outlive the next node.
		if f.machine() != j.Machine || j.Phase != mt.Complete || !powerHistory(j, f.e) {
			return false, errDenied
		}
	}
	if cp == 0 || cp != int(p.Request.ControlPlane.Replicas) || workers != int(p.Request.Workers.Replicas) {
		return false, nil
	}
	if next == nil {
		return true, nil
	}
	if !next.live(ctx) {
		return false, errDenied
	}
	if next.open(ctx, true) != nil {
		return false, nil
	}
	defer next.w.close()
	return false, next.advance(ctx, mt.Record{})
}
