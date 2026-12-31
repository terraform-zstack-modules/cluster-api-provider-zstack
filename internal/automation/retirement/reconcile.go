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

package retirement

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/cleanup"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/nodeverify"
	registration "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/registration"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
)

var (
	ErrDenied  = errors.New("CancellationAuthorityUnavailable")
	ErrUnknown = errors.New("CancellationResultUnknown")
)

const delivery = "infrastructure.cluster.x-k8s.io/delivery-"

type Journal interface {
	ReadOriginal(context.Context, approval.Target) (registration.History, error)
	Withdraw(context.Context, approval.Target, string) error
}
type Publisher interface {
	Publish(context.Context, nodeverify.Target) error
	Check(nodeverify.Target) reg.ConfirmCleanup
}

var _ Publisher = cleanup.Publisher{}
var _ Journal = registration.Reconciler{}

type Releaser interface {
	Release(context.Context, approval.Target) error
}

// API must read directly. Addresses and Quota are the original lease.Manager
// and approval.Resolver. They each fence even the absence of a first hold.
type Reconciler struct {
	API              client.Client
	Source           Source
	Journal          Journal
	Publisher        Publisher
	Addresses, Quota Releaser
}

type attempt struct {
	Snapshot
	req     infra.ZStackClusterRequest
	history registration.History
	cluster capi.Cluster
	infra   infra.ZStackCluster
}

func managed(obj client.Object) bool {
	_, paused := obj.GetAnnotations()[capi.PausedAnnotation]
	_, external := obj.GetAnnotations()[capi.ManagedByAnnotation]
	return !paused && !external
}
func (r Reconciler) load(ctx context.Context, ref approval.Target) (*attempt, error) {
	a := &attempt{}
	req := &a.req
	if r.API == nil || r.Source == nil || ref.UID == "" || r.API.Get(ctx, ref.Key, req) != nil || req.UID != ref.UID || req.DeletionTimestamp == nil || !managed(req) || !slices.Contains(req.Finalizers, infra.RequestFinalizer) {
		return nil, ErrDenied
	}
	owner, e := webhook.ReadRequestOwner(req)
	if e != nil {
		return nil, ErrDenied
	}
	s, e := r.Source.Observe(ctx, ref)
	if e != nil || ctx.Err() != nil || s.Target != ref || s.Binding.RequestUID != ref.UID || s.Owner != owner || s.Revision == "" || !time.Now().Before(s.ValidUntil) {
		return nil, ErrDenied
	}
	a.Snapshot = s
	return a, nil
}

func (r Reconciler) original(ctx context.Context, a *attempt) bool {
	if r.Journal == nil {
		return false
	}
	h, e := r.Journal.ReadOriginal(ctx, a.Target)
	key, b := a.Target.Key, a.Binding
	if a.NoSubmission {
		return errors.Is(e, registration.ErrOwner) && b.ClusterUID == "" && b.InfrastructureUID == "" && len(a.Originals) == 0
	}
	if e != nil || h.Target != a.Target || h.Original.Namespace != key.Namespace || h.Original.Name != key.Name || h.Frontend.ConnectionID != a.Owner.ConnectionID ||
		h.PolicyUID != a.Owner.PolicyUID || h.Principal != a.Owner.Principal || h.PrincipalUID != a.Owner.PrincipalUID {
		return false
	}
	// A checkpoint can precede lease.Bind. Only the acknowledged object UIDs
	// authorize deletion; never infer a missing identity from a name.
	if h.Objects["Cluster/"+key.Name] != b.ClusterUID || h.Objects["ZStackCluster/"+key.Name] != b.InfrastructureUID ||
		h.ClusterUID != "" && h.ClusterUID != b.ClusterUID || h.InfrastructureUID != "" && h.InfrastructureUID != b.InfrastructureUID {
		return false
	}
	a.history = h
	return (b.ClusterUID != "" && h.Declaration != "") || (len(h.Objects) == 0 && len(a.Originals) == 0)
}

func (r Reconciler) objects(ctx context.Context, a *attempt) bool {
	key := a.Target.Key
	cluster, z := &a.cluster, &a.infra
	read := func(obj client.Object, uid types.UID) bool {
		err := r.API.Get(ctx, key, obj)
		if apierrors.IsNotFound(err) {
			return true
		}
		return err == nil && uid != "" && uid == obj.GetUID() && managed(obj) && obj.GetAnnotations()[delivery+"request"] == a.history.Declaration
	}
	if !read(cluster, a.Binding.ClusterUID) || !read(z, a.Binding.InfrastructureUID) {
		return false
	}
	if z.UID != "" && (z.Annotations[delivery+"cluster"] != string(a.Binding.ClusterUID) || z.Spec.Project != a.history.Frontend.Project || z.Spec.NetworkID != a.history.Frontend.NetworkID || string(z.Spec.Platform) != string(a.history.Frontend.Platform)) {
		return false
	}
	if cluster.UID == "" {
		return true
	}
	ref := cluster.Spec.InfrastructureRef
	return (cluster.Spec.Paused == nil || !*cluster.Spec.Paused) && ref.Name == key.Name && ref.Kind == "ZStackCluster" && ref.APIGroup == infra.GroupVersion.Group &&
		(a.Binding.InfrastructureUID == "" || cluster.DeletionTimestamp != nil || z.UID != "" && z.DeletionTimestamp == nil)
}

func (a *attempt) scope() c.Scope {
	f := a.history.Frontend
	return c.Scope{Namespace: a.Target.Key.Namespace, Platform: f.Platform, Project: f.Project, ConnectionID: f.ConnectionID}
}

func (r Reconciler) current(ctx context.Context, a *attempt) bool {
	next, err := r.load(ctx, a.Target)
	if err != nil || next.req.ResourceVersion != a.req.ResourceVersion || !reflect.DeepEqual(next.Snapshot, a.Snapshot) {
		return false
	}
	if !a.Fenced {
		return true
	}
	return r.original(ctx, next) && r.objects(ctx, next) && reflect.DeepEqual(next.history, a.history) &&
		next.cluster.ResourceVersion == a.cluster.ResourceVersion && next.infra.ResourceVersion == a.infra.ResourceVersion && time.Now().Before(a.ValidUntil) && ctx.Err() == nil
}

func (r Reconciler) apply(ctx context.Context, a *attempt, w Work) (Phase, error) {
	if !r.current(ctx, a) {
		return Blocked, ErrDenied
	}
	if r.Source.Apply(ctx, w) != nil {
		return w.Phase, ErrUnknown
	}
	return w.Phase, nil
}

func (r Reconciler) Reconcile(ctx context.Context, ref approval.Target) (Phase, error) {
	a, err := r.load(ctx, ref)
	if err != nil {
		return Blocked, err
	}
	if !a.Fenced {
		return r.apply(ctx, a, a.work(Fence))
	}
	if !a.SubmissionSettled || !a.HistoryComplete {
		return Waiting, nil
	}
	if !r.original(ctx, a) || !r.objects(ctx, a) || !a.ExternalPreserved || a.Unexplained == nil || *a.Unexplained != 0 {
		return Blocked, ErrDenied
	}
	if !a.accounted(a.scope()) {
		return Waiting, nil
	}
	if a.cluster.UID != "" && a.cluster.DeletionTimestamp == nil {
		if !a.ready() {
			return Blocked, ErrDenied
		}
		return r.prepare(ctx, a)
	}
	if a.cluster.UID != "" || a.infra.UID != "" || !a.retired() {
		return Recycle, nil
	}
	if !a.ObjectsGone {
		return r.apply(ctx, a, a.work(Prune))
	}
	if a.history.Revision != "" {
		if !r.current(ctx, a) || r.Journal.Withdraw(ctx, ref, a.history.Revision) != nil {
			return Withdraw, ErrUnknown
		}
		return Withdraw, nil
	}
	if !a.ProbesGone || !a.GrantsGone {
		return r.apply(ctx, a, a.work(Close))
	}
	return r.finish(ctx, a)
}

func (r Reconciler) finish(ctx context.Context, a *attempt) (Phase, error) {
	if r.Addresses == nil || r.Quota == nil || !r.current(ctx, a) {
		return Blocked, ErrDenied
	}
	if r.Addresses.Release(ctx, a.Target) != nil {
		return Release, ErrUnknown
	}
	if !r.current(ctx, a) {
		return Release, ErrDenied
	}
	if r.Quota.Release(ctx, a.Target) != nil {
		return Release, ErrUnknown
	}
	if !r.current(ctx, a) {
		return Release, ErrDenied
	}
	req := &a.req
	base := req.DeepCopy()
	controllerutil.RemoveFinalizer(req, infra.RequestFinalizer)
	if r.API.Patch(ctx, req, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})) != nil {
		return Release, ErrUnknown
	}
	return Done, nil
}

func (r Reconciler) prepare(ctx context.Context, a *attempt) (Phase, error) {
	w := a.next()
	if w.Phase != Collect && w.Phase != Delete {
		return r.apply(ctx, a, w)
	}
	for _, o := range a.Originals {
		m := a.Machines[o.Create.ID]
		if m.NeverSubmitted || m.Inventory.State == c.InRecycleBin {
			continue
		}
		if r.Publisher == nil {
			return Blocked, ErrDenied
		}
		check := r.Publisher.Check(m.Target)
		if m.Evidence == nil || check == nil || !m.Evidence.Grant.Cancel || !check(ctx, *m.Evidence) ||
			!HandoffReady(m.Evidence, a.ValidUntil) {
			if !r.current(ctx, a) || r.Publisher.Publish(ctx, m.Target) != nil {
				return Collect, ErrUnknown
			}
			return Collect, nil
		}
		if !cleared(m) {
			action := a.work(Clear)
			action.Original = m.Original
			return r.apply(ctx, a, action)
		}
	}
	if !r.current(ctx, a) {
		return Delete, ErrDenied
	}
	// Reading the remaining machines and rechecking the authority can take
	// longer than the first proof has left. Never delete on a partial set.
	for _, m := range a.Machines {
		if !m.NeverSubmitted && m.Inventory.State != c.InRecycleBin && !HandoffReady(m.Evidence, a.ValidUntil) {
			return Collect, nil
		}
	}
	// The ledger CAS advances the snapshot revision. It must follow current,
	// never precede it. The subsequent delete is still pinned to the CAPI RV.
	if err := r.Source.RecordHandoff(ctx, a.Snapshot); err != nil {
		return Delete, err
	}
	for _, m := range a.Machines {
		if !m.NeverSubmitted && m.Inventory.State != c.InRecycleBin && !HandoffReady(m.Evidence, a.ValidUntil) {
			return Collect, nil
		}
	}
	if ctx.Err() != nil || !time.Now().Before(a.ValidUntil) {
		return Delete, ErrDenied
	}
	obj := &a.cluster
	if r.API.Delete(ctx, obj, client.Preconditions{UID: &obj.UID, ResourceVersion: &obj.ResourceVersion}) != nil {
		return Delete, ErrUnknown
	}
	return Delete, nil
}

// HandoffReady leaves time for the CAPI handoff after a live publication
// check. Consumers must still revalidate the original pair before acting.
func HandoffReady(f *reg.CleanupFiles, until time.Time) bool {
	minimum := time.Now().Add(5 * time.Second)
	return f != nil && f.Grant.Cancel && minimum.Before(until) && minimum.Before(f.Grant.ValidUntil) &&
		minimum.Before(f.Guest.ValidUntil) && !f.Guest.ValidUntil.After(f.Grant.ValidUntil)
}

func cleared(m Machine) bool {
	a, g := m.Evidence.Grant, m.Evidence.Guest
	s := m.Target.Subject
	return a.Cancel && a.FullRead && a.NodeUID == s.NodeUID && a.Ref.Delivery == s.Delivery && a.Ref.MachineInfrastructureUID == s.MachineInfrastructureUID &&
		a.Assurance == g.Assurance && a.Assurance.BootID == s.BootID && a.Ref == g.Ref && a.NodeUID == g.NodeUID && g.Protected &&
		g.Isolated && g.DeliveryStopped && g.CredentialsInvalid && g.PlatformChannel == wire.Absent && g.OriginalChannel == wire.Absent && time.Now().Before(g.ValidUntil)
}

// Never start a destructive sequence on a late, unidentified instance.
// A prior claim in flight must be observed, never armed a second time.
func (a *attempt) ready() bool {
	for _, m := range a.Machines {
		if m.NeverSubmitted || m.Inventory.State == c.InRecycleBin {
			continue
		}
		sub := m.Target.Subject
		if a.infra.UID == "" || a.history.ClusterUID != a.cluster.UID || a.history.InfrastructureUID != a.infra.UID || m.Claim != nil ||
			sub.NodeUID == "" || sub.BootID == "" || sub.MachineInfrastructureUID != m.InfrastructureUID ||
			sub.Account != a.history.Frontend.AccountUUID || sub.Delivery.Create != m.Create ||
			sub.Delivery.ImageID != m.ImageID || sub.Delivery.NetworkID != a.history.Frontend.NetworkID {
			return false
		}
	}
	return true
}
