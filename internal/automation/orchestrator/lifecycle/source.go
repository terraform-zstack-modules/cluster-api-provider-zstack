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

package lifecycle

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	strict "sigs.k8s.io/json"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	g "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	nv "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/nodeverify"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/guest/policy"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/registration"
	r "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/retirement"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
)

const LedgerName = "capz-cancellation"

type progress struct {
	Target            nv.Target
	System            types.UID
	Approval          string
	Drained, Detached bool
}
type ledger struct {
	Handoffs map[string]handoff `json:",omitempty"`
	Ref      approval.Target
	Binding  lease.Binding
	Nodes    map[string]progress
}
type frame struct {
	scale *approval.Plan
	r.Snapshot
	cm      core.ConfigMap
	state   ledger
	h       reg.History
	l       lease.Lease
	rows    []original
	permits []g.Permit
	journal g.Store
	seal    *original
}

func digest(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}
func (a Controller) journal(ctx context.Context, f *frame) error {
	ref := f.Target
	key := client.ObjectKey{Namespace: a.Policy.Namespace, Name: LedgerName}
	cm := &f.cm
	if a.CancelUID == "" || a.API.Get(ctx, key, cm) != nil || cm.UID != a.CancelUID || cm.ResourceVersion == "" || cm.DeletionTimestamp != nil {
		return r.ErrDenied
	}
	f.state = ledger{Ref: ref, Binding: f.Binding, Nodes: map[string]progress{}}
	if raw, ok := cm.Data[string(ref.UID)]; ok {
		var v ledger
		if bad, err := strict.UnmarshalStrict([]byte(raw), &v); err != nil || len(bad) != 0 || v.Ref != ref || v.Binding != f.Binding || v.Nodes == nil {
			return r.ErrDenied
		}
		f.state = v
	}
	return nil
}
func (a Controller) save(ctx context.Context, f *frame) error {
	raw, err := json.Marshal(f.state)
	if err != nil || !time.Now().Before(f.ValidUntil) {
		return r.ErrDenied
	}
	cm := &f.cm
	base := cm.DeepCopy()
	if cm.Data == nil {
		cm.Data = map[string]string{}
	}
	cm.Data[string(f.Target.UID)] = string(raw)
	if a.API.Patch(ctx, cm, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})) != nil {
		return r.ErrUnknown
	}
	return nil
}
func (a Controller) request(ctx context.Context, ref approval.Target) (*infra.ZStackClusterRequest, error) {
	var req infra.ZStackClusterRequest
	if a.API == nil || a.Guest == nil || a.Policy.Namespace == "" || a.Policy.Namespace == ref.Key.Namespace || a.Site.Scope.Namespace != ref.Key.Namespace || ref.UID == "" || a.API.Get(ctx, ref.Key, &req) != nil || req.UID != ref.UID || req.DeletionTimestamp == nil || !slices.Contains(req.Finalizers, infra.RequestFinalizer) {
		return nil, r.ErrDenied
	}
	owner, err := webhook.ReadRequestOwner(&req)
	if err != nil || owner != a.Owner || owner.ConnectionID != a.Site.Scope.ConnectionID {
		return nil, r.ErrDenied
	}
	return &req, nil
}
func (a Controller) fence(ctx context.Context, ref approval.Target) ([]g.Permit, error) {
	store, err := a.gatewayStore()
	if err != nil {
		return nil, err
	}
	if !g.WaitForIdle(ctx, store, a.Site) {
		return nil, r.ErrUnknown
	}
	permits, err := g.ReadPermits(ctx, a.API, a.Policy, a.PolicyUID)
	if err != nil || permits == nil {
		return nil, r.ErrDenied
	}
	var out []g.Permit
	for _, p := range permits {
		if p.Target.RequestUID != string(ref.UID) || !time.Now().Before(p.ValidUntil) {
			continue
		}
		if p.Site != a.Site || p.Target.Action == g.CreateVM || p.Target.Action == g.StartVM || p.Target.Action == g.StopVM || p.Target.Action == g.ResolveCatalog {
			return nil, r.ErrDenied
		}
		out = append(out, p)
	}
	pending, e := store.Pending(ctx, a.Site)
	if e != nil || len(pending) > 0 {
		return nil, r.ErrUnknown
	}
	return out, nil
}

func (a Controller) gatewayStore() (g.Store, error) {
	var out g.Store
	for _, site := range a.Router.Sites {
		if site.Site != a.Site {
			continue
		}
		store, ok := site.Journal.(g.Store)
		if !ok || store.API == nil || out.API != nil || site.Policy != a.Policy || site.PolicyUID != a.PolicyUID {
			return g.Store{}, r.ErrDenied
		}
		out = store
	}
	if out.API == nil {
		return g.Store{}, r.ErrDenied
	}
	return out, nil
}
func (a Controller) load(ctx context.Context, ref approval.Target) (*frame, error) {
	req, err := a.request(ctx, ref)
	if err != nil {
		return nil, err
	}
	var policyObj infra.ZStackResourcePolicy
	if a.API.Get(ctx, client.ObjectKey{Name: req.Spec.PolicyRef}, &policyObj) != nil || string(policyObj.UID) != a.Owner.PolicyUID || policyObj.DeletionTimestamp != nil || !policyObj.Spec.Enabled || !time.Now().Before(policyObj.Spec.ValidUntil.Time) || policyObj.Spec.AccountUUID != a.Site.AccountUUID {
		return nil, r.ErrDenied
	}
	f := &frame{Snapshot: r.Snapshot{Owner: a.Owner, Target: ref, ValidUntil: policyObj.Spec.ValidUntil.Time, Binding: lease.Binding{RequestUID: ref.UID}, Machines: map[string]r.Machine{}}}
	f.permits, err = a.fence(ctx, ref)
	if err != nil {
		return nil, err
	}
	f.h, err = a.Registration.ReadOriginal(ctx, ref)
	if errors.Is(err, reg.ErrOwner) {
		f.NoSubmission = true
		f.h.Target = ref
	} else if err != nil || f.h.Target != ref || f.h.PolicyUID != a.Owner.PolicyUID || f.h.Principal != a.Owner.Principal || f.h.PrincipalUID != a.Owner.PrincipalUID || f.h.Frontend.AccountUUID != a.Site.AccountUUID || f.h.Frontend.NetworkID != policyObj.Spec.NetworkID {
		return nil, r.ErrDenied
	}
	f.Binding.ClusterUID = f.h.Objects["Cluster/"+ref.Key.Name]
	f.Binding.InfrastructureUID = f.h.Objects["ZStackCluster/"+ref.Key.Name]
	if f.h.Revision != "" {
		f.l, err = a.Addresses.Retiring(ctx, ref)
		if err != nil || f.l.Binding != f.Binding || f.l.Frontend != f.h.Frontend || f.h.Binding.PolicyGeneration != policyObj.Generation || !time.Now().Before(f.h.Until) {
			return nil, r.ErrDenied
		}
		if f.h.Until.Before(f.ValidUntil) {
			f.ValidUntil = f.h.Until
		}
	}
	if a.journal(ctx, f) != nil {
		return nil, r.ErrDenied
	}
	f.journal, err = a.gatewayStore()
	if err != nil {
		return nil, err
	}
	f.rows, err = a.originals(ctx, f.Binding, f.h, &f.journal)
	if err != nil {
		return nil, err
	}
	for _, o := range f.rows {
		if o.ImageID != policyObj.Spec.ImageID || o.NetworkID != policyObj.Spec.NetworkID {
			return nil, r.ErrDenied
		}
	}
	return f, nil
}

func (a Controller) window(ctx context.Context, b lease.Binding, op c.Operation) (policy.Window, error) {
	w, err := a.Guest.Subject.ReadWindow(ctx, a.API, client.ObjectKey{Namespace: a.Policy.Namespace, Name: policy.EvidenceName}, a.Guest.GuestEvidenceUID, b, op)
	if err != nil || !w.AllowCancel || time.Now().Before(w.Opens) || !time.Now().Before(w.Closes) {
		return policy.Window{}, r.ErrDenied
	}
	return w, nil
}

func (a Controller) observe(ctx context.Context, ref approval.Target) (*frame, error) {
	f, err := a.load(ctx, ref)
	if err != nil {
		return nil, err
	}
	remaining, err := a.objects(ctx, f)
	if err != nil {
		return nil, err
	}
	for i := range f.rows {
		o := &f.rows[i]
		if o.needsSeal {
			f.seal = o
			f.Revision = digest([]any{f.h, f.cm.ResourceVersion, permitIdentity(f.permits), f.Binding, o.Create, o.z.UID, o.z.ResourceVersion})
			return f, nil
		}
	}
	if hooked(f.rows) {
		f.Revision = digest([]any{f.h, f.cm.ResourceVersion, permitIdentity(f.permits), f.Binding})
		return f, nil
	}
	f.ObjectsGone = len(remaining) == 0
	f.GrantsGone = len(f.permits) == 0 && f.h.Revision == ""
	f.ProbesGone, err = a.probes(ctx, f)
	if err != nil || !f.ProbesGone {
		return nil, r.ErrUnknown
	}
	if err := a.machines(ctx, f); err != nil {
		return nil, err
	}
	live, err := a.fence(ctx, ref)
	if err != nil {
		return nil, err
	}
	if !slices.Equal(permitIdentity(live), permitIdentity(f.permits)) {
		return nil, r.ErrUnknown
	}
	f.Fenced = true
	f.SubmissionSettled = true
	f.HistoryComplete = true
	f.Unexplained = new(int)
	f.ExternalPreserved = f.NoSubmission || f.h.Frontend.Mode == "ExternalTCP" && f.h.Frontend.FrontendID != "" && f.h.Frontend.ListenerID != ""
	f.JournalRevision = f.cm.ResourceVersion
	f.Revision = digest([]any{f.Snapshot, f.h, f.cm.ResourceVersion, permitIdentity(f.permits)})
	if f.Revision == "" || !time.Now().Before(f.ValidUntil) {
		return nil, r.ErrDenied
	}
	return f, nil
}
func (a Controller) Observe(ctx context.Context, ref approval.Target) (r.Snapshot, error) {
	f, err := a.observe(ctx, ref)
	if err != nil {
		return r.Snapshot{}, err
	}
	return f.Snapshot, nil
}

// The issuer refreshes the loan deadline on minute boundaries. Only
// compare grants already filtered by fence for current validity. Preserve
// independent log expiry, approvals, command payloads and site bindings.
// Never pass the comparison copies to a gateway as authorization.
func permitIdentity(rows []g.Permit) []g.Permit {
	out := slices.Clone(rows)
	for i := range out {
		out[i].ValidUntil = time.Time{}
	}
	return out
}
