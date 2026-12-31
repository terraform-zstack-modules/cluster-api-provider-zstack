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
	"crypto/sha256"
	"fmt"
	"time"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/cleanup"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/hostverify"
	mt "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/maintenance"
	nv "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/nodeverify"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/guest/policy"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
)

func (f *frame) grant(ctx context.Context, t nv.Target) (nv.Grant, error) {
	g, _, err := f.grantWindow(ctx, t)
	return g, err
}

func (f *frame) grantWindow(ctx context.Context, t nv.Target) (nv.Grant, policy.Window, error) {
	if f.w == nil || f.t != t || !f.live(ctx) || !f.node(ctx) {
		return nv.Grant{}, policy.Window{}, errDenied
	}
	pod, err := f.w.observer(ctx, f.m.Status.NodeRef.Name)
	if err != nil {
		return nv.Grant{}, policy.Window{}, errDenied
	}
	e, err := f.evidence(ctx, f.e.Create)
	if err != nil || !f.sameOrigin(e) {
		return nv.Grant{}, policy.Window{}, errDenied
	}
	return f.issueGrant(ctx, pod, e)
}

// bind gates access to the observer. Refresh the approval after the live
// reads so grant and policy use the same window, never a previous call's.
func (f *frame) issueGrant(ctx context.Context, pod nv.ObserverPod, e gateway.Evidence) (nv.Grant, policy.Window, error) {
	w, err := f.window(ctx)
	if err != nil || w.ApprovalID == f.h.ApprovalID || f.cancelling() && !w.AllowCancel {
		return nv.Grant{}, policy.Window{}, errDenied
	}
	t := f.t
	until := w.ValidUntil
	if f.p != nil && f.h.Until.Before(until) {
		until = f.h.Until
	}
	revision := sha256.Sum256([]byte(fmt.Sprintf("%q/%q/%q/%q/%q/%q/%q", f.h.Revision, w.ApprovalID, f.w.system, pod.UID, pod.AccountUID, pod.DaemonSetUID, e.TaskID)))
	return nv.Grant{RetiringWorker: f.retiring(), Target: t, Mode: nv.Registered, Operation: e.Create, Receipt: c.NewReceipt(e.Outcome, e.TaskID, c.NoFailure), OriginalTaskID: e.TaskID, Revision: fmt.Sprintf("%x", revision), ValidUntil: until, SystemUID: f.w.system, Observer: pod, Access: "Gateway", ConnectionSecret: f.record.ConnectionSecret, FullRead: true}, w, nil
}

func (f *frame) policy(ctx context.Context, t nv.Target) (cleanup.Policy, error) {
	grant, w, err := f.grantWindow(ctx, t)
	if err != nil {
		return cleanup.Policy{}, errDenied
	}
	rows, err := f.ledger(ctx)
	if err != nil {
		return cleanup.Policy{}, errDenied
	}
	j := rows[f.e.Create.Binding.VMUUID]
	now := time.Now()
	p := cleanup.Policy{Grant: grant, ServerVersion: f.l.ServerVersion, Method: "StopStart", ValidUntil: grant.ValidUntil,
		AllowRemove: w.AllowRemove && !now.Before(w.Opens) && now.Before(w.Closes), MaintenanceApproved: w.AllowStopStart && w.LoadProtected, Cancel: f.cancelling()}
	if p.AllowRemove && w.Closes.Before(p.ValidUntil) {
		p.ValidUntil = w.Closes
	}
	if j.Phase == mt.Checking || j.Phase == mt.Complete {
		if !j.MatchesRecovery(t) || !powerHistory(j, f.e) || !f.revoked(ctx) {
			return cleanup.Policy{}, errDenied
		}
		p.PreviousBootID = j.Original.Subject.BootID
		p.StopStartVerified = true
		p.CredentialsInvalid = true
	}
	if p.Cancel {
		if !w.AllowCancel || f.Cancellation == nil || (f.p != nil || f.retiring()) && j.Phase != mt.Complete {
			return cleanup.Policy{}, errDenied
		}
		stopped, isolated, e := f.Cancellation(ctx, t)
		if e != nil {
			return cleanup.Policy{}, errDenied
		}
		p.DeliveryStopped = stopped && f.closed(ctx)
		p.Isolated = p.DeliveryStopped && isolated
		if (f.p != nil || f.retiring()) && !p.Isolated {
			return cleanup.Policy{}, errDenied
		}
		p.IsolationAccepted = p.Isolated
		p.AllowIsolate = w.AllowCancel
		p.CredentialsInvalid = f.revoked(ctx)
	}
	return p, nil
}

// checker cannot publish. Its Resolve still reads the live observer and
// workload identity via policy on every check. Only collection needs a
// separate observer lookup to bind an exec session.
func (f *frame) checker() cleanup.Publisher {
	return cleanup.Publisher{API: f.API, Namespace: f.Namespace, SecretUID: f.CleanupUID, Resolve: f.policy}
}

func (f *frame) publisher(ctx context.Context) (cleanup.Publisher, error) {
	var session loan
	var channel nv.Channel
	if f.w != nil {
		pod, err := f.w.observer(ctx, f.m.Status.NodeRef.Name)
		if err != nil {
			return cleanup.Publisher{}, errDenied
		}
		session = loan{w: f.w, pod: pod}
		channel.SystemUID = f.w.system
		channel.Execute = session
	}
	authorize := func(ctx context.Context, q identity.Request) (identity.Registration, error) {
		scoped, err := f.scope(ctx)
		if err != nil {
			return identity.Registration{}, errDenied
		}
		return f.Router.Store.Authorize(scoped, q)
	}
	site := nv.Site{Scope: f.Site.Scope, Mode: nv.Registered, Channel: &channel, Resolve: f.grant,
		Bindings: identity.BindingStore{Reader: f.API, Authorize: authorize},
		Record: func(ctx context.Context, a hostverify.Audit) error {
			log.FromContext(ctx).Info("Guest verification", "auditID", a.ID, "result", a.Result)
			return ctx.Err()
		},
		Open: func(ctx context.Context, g nv.Grant) (nv.Session, error) {
			if session.w == nil || session.pod != g.Observer {
				return nv.Session{}, errDenied
			}
			pool, err := f.Router.Observer(ctx, g, f.l.Binding, authorize)
			if err != nil {
				return nv.Session{}, errDenied
			}
			return nv.Session{Grant: g, Pool: pool, Workload: session, Close: func(ctx context.Context) error { return ctx.Err() }}, nil
		}}
	p := f.checker()
	var err error
	p.Verifier, err = nv.New(site)
	return p, err
}

func (r Controller) resolve(ctx context.Context, t nv.Target) (*frame, error) {
	e, err := r.evidence(ctx, t.Subject.Delivery.Create)
	if err != nil || r.Load == nil {
		return nil, errDenied
	}
	p, l, h, err := r.Load(ctx, types.UID(e.RequestUID))
	if err != nil {
		return nil, errDenied
	}
	f, err := r.bind(ctx, p, l, h, t.Infrastructure)
	if err != nil {
		return nil, errDenied
	}
	f.t.Subject.BootID = t.Subject.BootID
	if f.t != t || t.Subject.BootID == "" || f.open(ctx, false) != nil {
		return nil, errDenied
	}
	return f, nil
}

func (r Controller) Publish(ctx context.Context, t nv.Target) error {
	f, err := r.resolve(ctx, t)
	if err != nil {
		return errDenied
	}
	defer f.w.close()
	if f.z.DeletionTimestamp != nil || !f.cancelling() {
		return errDenied
	}
	p, err := f.publisher(ctx)
	if err != nil {
		return errDenied
	}
	return p.Publish(ctx, t)
}

func (r Controller) Check(t nv.Target) reg.ConfirmCleanup {
	return func(ctx context.Context, pair reg.CleanupFiles) bool {
		f, err := r.resolve(ctx, t)
		if err != nil {
			return false
		}
		defer f.w.close()
		return f.checker().Check(t)(ctx, pair)
	}
}

func (r Controller) Confirm(ctx context.Context, pair reg.CleanupFiles) bool {
	a := pair.Grant
	op := a.Ref.Delivery.Create
	var machines infra.ZStackMachineList
	if !time.Now().Before(pair.Guest.ValidUntil) || pair.Guest.ValidUntil.After(a.ValidUntil) {
		return false
	}
	if r.API == nil || a.Ref.MachineInfrastructureUID == "" || r.API.List(ctx, &machines, client.InNamespace(op.Binding.Scope.Namespace)) != nil || machines.Continue != "" {
		return false
	}
	var t nv.Target
	for i := range machines.Items {
		z := &machines.Items[i]
		if z.UID == a.Ref.MachineInfrastructureUID {
			if t.Infrastructure.Name != "" {
				return false
			}
			t.Infrastructure = client.ObjectKeyFromObject(z)
		}
	}
	t.Subject.Delivery = a.Ref.Delivery
	t.Subject.MachineInfrastructureUID = a.Ref.MachineInfrastructureUID
	t.Subject.Account = a.Ref.Account
	t.Subject.TagUUID = a.Ref.TagUUID
	t.Subject.NodeUID = a.NodeUID
	t.Subject.BootID = a.Assurance.BootID
	return t.Infrastructure.Name != "" && r.Check(t)(ctx, pair)
}
