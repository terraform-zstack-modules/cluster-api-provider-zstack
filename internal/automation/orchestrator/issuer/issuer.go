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

// Package issuer projects the independently approved, bound machines to a
// protected Gateway policy. It runs under a separate site service account.
package issuer

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"
	strict "sigs.k8s.io/json"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	g "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/endpoint"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/enrollment"
	auto "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/registration"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
)

// Config is a site approval, not supplied by a tenant or the CAPZ manager.
type Config struct {
	EnrollmentUID, GuestUID                                                     types.UID
	AllowRetire                                                                 bool
	EvidenceUID                                                                 types.UID
	ListenerSHA256                                                              string
	Site                                                                        g.Site
	Binding                                                                     webhook.SiteBinding
	Owner                                                                       webhook.RequestOwner
	SystemNamespace, PolicyName, RegistrationFile, IdentityName, ResourcePolicy string
	PolicyUID, RegistrationUID                                                  types.UID
	NetworkID, ImageID, LogDigest                                               string
	ValidUntil                                                                  time.Time
}

type Publisher struct {
	Config
	API client.Client
}

const permitsKey = "permits.json"

func (p Publisher) approved(ctx context.Context) bool {
	s, b := p.Site.Scope, p.Binding
	var policy infra.ZStackResourcePolicy
	var conn infra.ZStackClusterIdentity
	var ns core.Namespace
	if p.API.Get(ctx, client.ObjectKey{Name: p.ResourcePolicy}, &policy) != nil || policy.DeletionTimestamp != nil || string(policy.UID) != b.PolicyUID || policy.Generation != b.PolicyGeneration ||
		p.API.Get(ctx, client.ObjectKey{Name: p.IdentityName}, &conn) != nil || conn.DeletionTimestamp != nil || string(conn.UID) != s.ConnectionID ||
		p.API.Get(ctx, client.ObjectKey{Name: s.Namespace}, &ns) != nil || ns.DeletionTimestamp != nil || ns.Status.Phase != core.NamespaceActive {
		return false
	}
	v := policy.Spec
	return v.Enabled && v.EndpointMode == "ExternalTCP" && v.Retirement == "Delay" && v.AccountUUID == p.Site.AccountUUID && v.Project == s.Project && v.ImageID == p.ImageID && v.NetworkID == p.NetworkID &&
		v.NamespaceSelector.Name == s.Namespace && v.NamespaceSelector.UID == string(ns.UID) && v.IdentityRef.Name == conn.Name && v.IdentityRef.UID == s.ConnectionID &&
		c.Platform(conn.Spec.Platform) == s.Platform && b.ConnectionID == s.ConnectionID && p.Owner.ConnectionID == b.ConnectionID && p.Owner.PolicyUID == b.PolicyUID &&
		time.Now().Before(p.ValidUntil) && !p.ValidUntil.After(v.ValidUntil.Time)
}

type publication struct {
	cancel, historical bool
	binding            lease.Binding
	config             Config
	auth               g.Authorization
	record             auto.History
	store              reg.Store
	owner              capi.Cluster
	cluster            infra.ZStackCluster
	grant              reg.Projection
}

func (p Publisher) publication(ctx context.Context, r *infra.ZStackClusterRequest) (*publication, error) {
	owner, err := webhook.ReadRequestOwner(r)
	if err != nil || owner != p.Owner || !slices.Equal(r.Finalizers, []string{infra.RequestFinalizer}) ||
		r.Spec.IdentityRef != p.IdentityName || r.Spec.PolicyRef != p.ResourcePolicy || r.Namespace != p.Site.Scope.Namespace {
		return nil, g.ErrDenied
	}
	reader := auto.Reconciler{Resolver: approval.Resolver{SystemNamespace: p.SystemNamespace, Reader: p.API}, SecretUID: p.RegistrationUID}
	ref := approval.Target{Key: client.ObjectKeyFromObject(r), UID: r.UID}
	h, err := reader.ReadOriginal(ctx, ref)
	if err != nil || h.Binding != p.Binding || h.Revision == "" || h.Principal != owner.Principal || h.PrincipalUID != owner.PrincipalUID || h.PolicyUID != p.Binding.PolicyUID ||
		h.ApprovalID == "" || h.Original.KubernetesVersion != r.Spec.KubernetesVersion || len(h.Objects) != 7 || h.ClusterUID == "" || h.InfrastructureUID == "" ||
		h.Objects["Cluster/"+r.Name] != h.ClusterUID || h.Objects["ZStackCluster/"+r.Name] != h.InfrastructureUID {
		return nil, g.ErrDenied
	}
	return p.fromHistory(ctx, h, r.DeletionTimestamp != nil)
}

func (q *publication) projected(ctx context.Context) (reg.Projection, error) {
	h := q.record
	owner := q.store.Reader.Get(ctx, h.Target.Key, &q.owner)
	clusterErr := q.store.Reader.Get(ctx, h.Target.Key, &q.cluster)
	if owner != nil || clusterErr != nil {
		ownerGone := apierrors.IsNotFound(owner) || owner == nil && q.owner.UID == h.ClusterUID && q.owner.DeletionTimestamp != nil
		infraGone := apierrors.IsNotFound(clusterErr) || clusterErr == nil && q.cluster.UID == h.InfrastructureUID && q.cluster.DeletionTimestamp != nil
		if !q.cancel || !ownerGone || !infraGone {
			return reg.Projection{}, g.ErrDenied
		}
		q.historical = true
		return q.store.RecoveryProjection(string(h.ClusterUID), string(h.InfrastructureUID), h.Revision)
	}
	if q.owner.UID != h.ClusterUID || q.cluster.UID != h.InfrastructureUID || (!q.cancel && (q.owner.DeletionTimestamp != nil || q.cluster.DeletionTimestamp != nil)) {
		return reg.Projection{}, g.ErrDenied
	}
	bound, err := q.store.CheckCluster(ctx, &q.owner, &q.cluster)
	if err != nil {
		return reg.Projection{}, g.ErrDenied
	}
	return q.store.CurrentProjection(bound, h.Revision)
}

func (p Publisher) fromHistory(ctx context.Context, h auto.History, cancel bool) (*publication, error) {
	ref := h.Target
	q := &publication{cancel: cancel, binding: lease.Binding{RequestUID: h.Target.UID, ClusterUID: h.ClusterUID, InfrastructureUID: h.InfrastructureUID}, config: p.Config, record: h, store: reg.Store{Reader: p.API, Path: p.RegistrationFile}}
	v, err := q.projected(ctx)
	if err != nil || v.Evidence.RequestUID != string(ref.UID) || v.Evidence.LogIsolationDigest != p.LogDigest || v.ImageID != p.ImageID || v.NetworkID != p.NetworkID || v.AccountUUID != p.Site.AccountUUID || v.Project != p.Site.Scope.Project || v.Platform != p.Site.Scope.Platform || v.ConnectionID != p.Binding.ConnectionID || !v.ValidUntil.Equal(h.Until) {
		return nil, g.ErrDenied
	}
	// Keep credentials, approval and payload stable while a short loan runs.
	deadline := time.Now().UTC().Truncate(time.Minute).Add(90 * time.Second)
	for _, limit := range []time.Time{h.Until, p.ValidUntil, v.Evidence.LogIsolation.ValidUntil} {
		if deadline.After(limit) {
			deadline = limit
		}
	}
	if !time.Now().Before(deadline) {
		return nil, g.ErrDenied
	}
	q.auth = g.Authorization{Site: p.Site, Binding: h.Binding, ApprovalID: h.ApprovalID, Capabilities: c.Allowed, ValidUntil: deadline, LogDigest: p.LogDigest, LogValidUntil: v.Evidence.LogIsolation.ValidUntil}
	q.grant = v
	if !q.enrolled(ctx) {
		return nil, g.ErrDenied
	}
	if cancel {
		d := sha256.Sum256([]byte("cancel-read/" + h.ApprovalID + "/" + string(h.Target.UID)))
		q.auth.ApprovalID = fmt.Sprintf("%x", d[:16])
	}
	return q, nil
}

func (cfg Config) enrollment(ctx context.Context, api client.Reader) (enrollment.Enrollment, error) {
	var cm core.ConfigMap
	if cfg.EnrollmentUID == "" || api.Get(ctx, client.ObjectKey{Namespace: cfg.SystemNamespace, Name: "capz-site-enrollment"}, &cm) != nil || cm.UID != cfg.EnrollmentUID || cm.DeletionTimestamp != nil {
		return enrollment.Enrollment{}, g.ErrDenied
	}
	var e enrollment.Enrollment
	if bad, err := strict.UnmarshalStrict([]byte(cm.Data["enrollment.json"]), &e); err != nil || len(bad) > 0 {
		return enrollment.Enrollment{}, g.ErrDenied
	}
	return e, nil
}

func (q *publication) enrolled(ctx context.Context) bool {
	cfg := q.config
	e, err := cfg.enrollment(ctx, q.store.Reader)
	if err != nil {
		return false
	}
	l := lease.Lease{Binding: q.binding, Frontend: q.record.Frontend, ReservationRevision: q.grant.Frontend.Revision}
	p := e.Permit
	return e.Site == cfg.Site && e.Owner == cfg.Owner && e.NetworkID == cfg.NetworkID && e.ImageID == cfg.ImageID && p.Binding == cfg.Binding &&
		(!cfg.AllowRetire || (p.DedicatedRoot && p.RetentionVerified && p.NoManagedBackends)) && p.Capabilities == c.Allowed && p.CAPZLogs && p.ProtectedBindings && p.DeliveryVerified && p.MetadataIsolated && p.LogDigest == cfg.LogDigest &&
		p.ApprovalID != "" && p.ReservationRevision == "" && !p.ValidUntil.Before(q.record.Until) && !p.LogValidUntil.Before(q.record.Until) && e.ApprovalID(l) == q.record.ApprovalID
}

func (q *publication) permit(cmd g.Command) g.Permit {
	a := q.auth
	a.Target = cmd.Target
	return g.Permit{Authorization: a, PayloadSHA256: cmd.Digest(), NetworkID: q.config.NetworkID, ImageID: q.config.ImageID}
}

func (p Publisher) automated(ctx context.Context, projections *[]endpoint.Projection) []g.Permit {
	var requests infra.ZStackClusterRequestList
	var machines infra.ZStackMachineList
	ns := client.InNamespace(p.Site.Scope.Namespace)
	if !p.approved(ctx) || p.API.List(ctx, &requests, ns) != nil || requests.Continue != "" || p.API.List(ctx, &machines, ns) != nil || machines.Continue != "" {
		return nil
	}
	var out []g.Permit
	evidence, evidenceErr := g.ReadEvidence(ctx, p.API, client.ObjectKey{Namespace: p.SystemNamespace, Name: g.EvidenceName}, p.EvidenceUID)

	for i := range requests.Items {
		if permit, e := p.catalog(ctx, &requests.Items[i]); e == nil {
			out = append(out, permit)
		}
		q, err := p.publication(ctx, &requests.Items[i])
		if err != nil || evidenceErr != nil {
			continue
		}
		if q.historical {
			out = append(out, q.delegations(ctx, nil, evidence)...)
			continue
		}
		retiring := requests.Items[i].DeletionTimestamp != nil
		if projection, permit, ok := q.member(ctx, machines.Items, evidence, retiring); ok {
			*projections = append(*projections, projection)
			out = append(out, permit)
		}
		out = append(out, q.delegations(ctx, machines.Items, evidence)...)
		if retiring {
			continue
		}

		for j := range machines.Items {
			out = append(out, q.machine(ctx, &machines.Items[j])...)
		}
	}
	if !p.approved(ctx) {
		*projections = nil
		return nil
	}
	return out
}

// Independently approved cleanup and recovery permits are maintained in a
// separate key. Never derive them from permission to create a machine.
func (p Publisher) delegated(data string) ([]g.Permit, error) {
	if data == "" {
		return nil, nil
	}
	var items []g.Permit
	if extra, err := strict.UnmarshalStrict([]byte(data), &items); err != nil || len(extra) > 0 {
		return nil, g.ErrDenied
	}
	for _, item := range items {
		if item.Target.Action == g.CreateVM || item.Target.Action == g.ResolveCatalog || item.Site != p.Site || item.Binding != p.Binding || item.ImageID != p.ImageID || item.NetworkID != p.NetworkID {
			return nil, g.ErrDenied
		}
	}
	return items, nil
}

// Publish replaces the projection using one optimistic CAS. The issuer never
// creates a missing ConfigMap or accepts a same-named replacement.
func (p Publisher) Publish(ctx context.Context) error {
	var cm core.ConfigMap
	key := client.ObjectKey{Namespace: p.SystemNamespace, Name: p.PolicyName}
	if p.API == nil || key.Namespace == "" || key.Name == "" || p.Site.Scope.Namespace == "" || p.Site.Scope.Namespace == key.Namespace || p.PolicyUID == "" || p.RegistrationUID == "" || p.API.Get(ctx, key, &cm) != nil || cm.UID != p.PolicyUID || cm.DeletionTimestamp != nil || cm.ResourceVersion == "" {
		return g.ErrDenied
	}
	delegated, err := p.delegated(cm.Data["delegated.json"])
	rows := []endpoint.Projection{}
	all := []g.Permit{}
	if err == nil {
		all = append(append(all, delegated...), p.automated(ctx, &rows)...)
	}
	slices.SortFunc(all, func(a, b g.Permit) int { return strings.Compare(a.PayloadSHA256, b.PayloadSHA256) })
	raw, e := json.Marshal(all)
	if e != nil || len(raw) > core.MaxSecretSize {
		return g.ErrDenied
	}
	entries, e := json.Marshal(rows)
	if e != nil || len(raw)+len(entries) > core.MaxSecretSize {
		return g.ErrDenied
	}
	if string(raw) != cm.Data[permitsKey] || string(entries) != cm.Data[endpoint.ProjectionKey] {
		base := cm.DeepCopy()
		if cm.Data == nil {
			cm.Data = map[string]string{}
		}
		cm.Data[permitsKey] = string(raw)
		cm.Data[endpoint.ProjectionKey] = string(entries)
		if p.API.Patch(ctx, &cm, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})) != nil {
			return g.ErrDenied
		}
	}
	return err
}

// The catalog read breaks the admission/registration cycle. It grants no
// machine access and is derived from the independent enrollment only.
func (p Publisher) catalog(ctx context.Context, r *infra.ZStackClusterRequest) (g.Permit, error) {
	owner, err := webhook.ReadRequestOwner(r)
	if err != nil || owner != p.Owner || r.UID == "" || r.DeletionTimestamp != nil || !slices.Equal(r.Finalizers, []string{infra.RequestFinalizer}) ||
		r.Spec.IdentityRef != p.IdentityName || r.Spec.PolicyRef != p.ResourcePolicy || r.Namespace != p.Site.Scope.Namespace {
		return g.Permit{}, g.ErrDenied
	}
	e, err := p.enrollment(ctx, p.API)
	a := e.Permit
	if err != nil || e.Site != p.Site || e.ImageID != p.ImageID || e.NetworkID != p.NetworkID || e.Owner != p.Owner || a.Binding != p.Binding || a.ApprovalID == "" || a.Capabilities != c.Allowed || !a.CAPZLogs || a.LogDigest != p.LogDigest {
		return g.Permit{}, g.ErrDenied
	}
	deadline := time.Now().UTC().Truncate(time.Minute).Add(90 * time.Second)
	for _, limit := range []time.Time{a.ValidUntil, p.ValidUntil, a.LogValidUntil} {
		if deadline.After(limit) {
			deadline = limit
		}
	}
	if !time.Now().Before(deadline) {
		return g.Permit{}, g.ErrDenied
	}
	target := g.Target{RequestUID: string(r.UID), Action: g.ResolveCatalog}
	d := sha256.Sum256([]byte("catalog/" + a.ApprovalID + "/" + string(r.UID)))
	auth := g.Authorization{Site: p.Site, Target: target, ApprovalID: fmt.Sprintf("%x", d[:16]), Capabilities: c.Allowed, Binding: p.Binding, ValidUntil: deadline}
	return g.Permit{Authorization: auth, NetworkID: p.NetworkID, ImageID: p.ImageID, PayloadSHA256: (g.Command{Target: target}).Digest()}, nil
}
