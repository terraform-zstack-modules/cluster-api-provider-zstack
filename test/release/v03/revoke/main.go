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

package main

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"syscall"
	"time"

	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	configv1 "k8s.io/client-go/tools/clientcmd/api/v1"
	kcp "sigs.k8s.io/cluster-api/api/controlplane/kubeadm/v1beta2"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"
	strict "sigs.k8s.io/json"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	mt "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/maintenance"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/enrollment"
	auto "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/registration"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/workload"
)

type config struct {
	LedgerUID, MaintenanceUID                                  types.UID
	Frontend                                                   lease.Frontend
	Revision                                                   string
	SystemNamespace, ProbeJournal, Journal                     string
	EnrollmentUID, RegistrationUID, EvidenceUID, ManagementUID types.UID
	Enrollment                                                 enrollment.Enrollment
	BootstrapType                                              core.SecretType
	ExclusiveNewClusters, AllowInitialRevocation               bool
	Opens, Closes                                              time.Time
}
type site struct {
	config
	api client.Client
}

func decode(raw []byte, out any) bool {
	extra, e := strict.UnmarshalStrict(raw, out)
	return e == nil && len(extra) == 0
}

func main() {
	var c config
	input := os.Stdin
	if os.Getenv("CAPZ_MOUNTED_CONFIG") == "1" {
		f, err := os.Open("/config/config.json")
		if err != nil {
			log.Fatal("SiteRevocationDisabled")
		}
		defer func() { _ = f.Close() }()
		input = f
	}
	data, err := io.ReadAll(io.LimitReader(input, 1<<20+1))
	if err != nil || len(data) > 1<<20 || !decode(data, &c) || run(c) != nil {
		log.Fatal("SiteRevocationDisabled")
	}
}

func run(c config) error {
	seen := map[string]bool{}
	for _, ns := range []string{c.SystemNamespace, c.Journal, c.ProbeJournal, c.Enrollment.Site.Scope.Namespace} {
		if ns == "" || seen[ns] {
			return errDenied
		}
		seen[ns] = true
	}
	if !c.ExclusiveNewClusters || !c.AllowInitialRevocation || c.BootstrapType != core.SecretTypeBootstrapToken ||
		c.Opens.IsZero() || !c.Opens.Before(c.Closes) || c.Closes.After(c.Enrollment.Permit.ValidUntil) {
		return errDenied
	}
	cfg, e := rest.InClusterConfig()
	scheme := runtime.NewScheme()
	if e != nil || core.AddToScheme(scheme) != nil || capi.AddToScheme(scheme) != nil ||
		kcp.AddToScheme(scheme) != nil || infra.AddToScheme(scheme) != nil {
		return errDenied
	}
	cfg.Timeout = 5 * time.Second
	api, e := client.New(cfg, client.Options{Scheme: scheme})
	if e != nil {
		return errDenied
	}
	s := site{config: c, api: api}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for {
		var list infra.ZStackClusterRequestList
		if api.List(ctx, &list, client.InNamespace(c.Enrollment.Site.Scope.Namespace)) != nil || list.Continue != "" {
			log.Print("InitialTokenInventoryUnavailable")
		} else {
			for j := range list.Items {
				req := &list.Items[j]
				if !s.eligible(req) {
					continue
				}
				bounded, stop := context.WithTimeout(ctx, time.Minute)
				if s.reconcile(bounded, approval.Target{Key: client.ObjectKeyFromObject(req), UID: req.UID}) != nil {
					log.Print("InitialTokenRetirementPending")
				}
				stop()
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func (s site) eligible(req *infra.ZStackClusterRequest) bool {
	owner, e := webhook.ReadRequestOwner(req)
	now := time.Now()
	return e == nil && owner == s.Enrollment.Owner && req.Namespace == s.Enrollment.Site.Scope.Namespace &&
		req.Generation == 1 && req.Status.ObservedGeneration == 1 && req.Status.Reason == "CleanupPending" &&
		req.UID != "" && req.DeletionTimestamp == nil &&
		slices.Equal(req.Finalizers, []string{infra.RequestFinalizer}) && req.Status.Phase == "Provisioning" &&
		!req.CreationTimestamp.Before(&meta.Time{Time: s.Opens}) && !req.CreationTimestamp.After(now) &&
		now.Before(s.Closes) && now.Before(req.CreationTimestamp.Add(2*time.Hour))
}

type origin struct {
	history auto.History
	pin     workload.AccessPin
	owner   capi.Cluster
	z       infra.ZStackCluster
	store   reg.Store
	scoped  context.Context
}

func (s site) checked(ctx context.Context, t approval.Target) (auto.History, error) {
	var req infra.ZStackClusterRequest
	if s.api.Get(ctx, t.Key, &req) != nil || req.UID != t.UID || !s.eligible(&req) {
		return auto.History{}, errDenied
	}
	if !s.approved(ctx, &req) || !s.unfinished(ctx, t.UID) {
		return auto.History{}, errDenied
	}
	e := s.Enrollment
	r := auto.Reconciler{Resolver: approval.Resolver{Reader: s.api, SystemNamespace: s.SystemNamespace},
		SecretUID: s.RegistrationUID}
	h, err := r.ReadOriginal(ctx, t)
	if err != nil || h.Target != t || h.Principal != e.Owner.Principal || h.PrincipalUID != e.Owner.PrincipalUID ||
		h.Binding != e.Permit.Binding || h.Revision == "" || !time.Now().Before(h.Until) || len(h.Objects) != 7 ||
		req.Spec.WorkerReplicas != h.Original.Workers.Replicas || h.ClusterUID == "" || h.InfrastructureUID == "" {
		return auto.History{}, errDenied
	}
	if !s.held(ctx, req, h) {
		return auto.History{}, errDenied
	}
	return h, nil
}

func (s site) held(ctx context.Context, req infra.ZStackClusterRequest, h auto.History) bool {
	t, e := h.Target, s.Enrollment
	m := lease.Manager{Reader: s.api, SystemNamespace: s.SystemNamespace}
	l, err := m.HoldFor(ctx, s.LedgerUID, s.Frontend)
	if err != nil || l.RequestUID != t.UID || l.ClusterUID != h.ClusterUID || l.InfrastructureUID != h.InfrastructureUID ||
		l.Name != req.Name || l.Namespace != req.Namespace || l.Declaration != h.Declaration ||
		l.ReservationRevision != s.Revision ||
		l.PolicyUID != e.Owner.PolicyUID || e.ApprovalID(l) != h.ApprovalID || l.Approval().ExternalID != h.ExternalID ||
		req.Status.ClusterUID != string(l.ClusterUID) || req.Status.InfrastructureUID != string(l.InfrastructureUID) {
		return false
	}
	return true
}

func (s site) original(ctx context.Context, t approval.Target) (*origin, error) {
	h, err := s.checked(ctx, t)
	if err != nil {
		return nil, errDenied
	}
	e := s.Enrollment
	o := &origin{history: h, store: reg.Store{Reader: s.api, Path: "/etc/capz/registration.json"}}
	if s.api.Get(ctx, t.Key, &o.owner) != nil || o.owner.UID != h.ClusterUID || o.owner.DeletionTimestamp != nil ||
		s.api.Get(ctx, t.Key, &o.z) != nil || o.z.UID != h.InfrastructureUID || o.z.DeletionTimestamp != nil {
		return nil, errDenied
	}
	o.scoped, err = o.store.CheckCluster(ctx, &o.owner, &o.z)
	if err != nil {
		return nil, errDenied
	}
	p, err := o.store.CurrentProjection(o.scoped, h.Revision)
	if err != nil || p.Evidence.RequestUID != string(t.UID) || p.AccountUUID != e.Site.AccountUUID ||
		p.ImageID != e.ImageID || p.NetworkID != e.NetworkID || p.ConnectionID != e.Site.Scope.ConnectionID {
		return nil, errDenied
	}
	if s.readPin(ctx, o) != nil {
		return nil, errDenied
	}
	return o, nil
}

func (s site) readPin(ctx context.Context, o *origin) error {
	h := o.history
	key := client.ObjectKey{Namespace: s.ProbeJournal, Name: "workload-" + sum([]byte(h.Target.UID))}
	var cm core.ConfigMap
	if s.api.Get(ctx, key, &cm) != nil || cm.Immutable == nil || !*cm.Immutable || cm.DeletionTimestamp != nil ||
		cm.Data["cluster"] != string(h.ClusterUID) || cm.Data["infra"] != string(h.InfrastructureUID) ||
		!decode([]byte(cm.Data["identity"]), &o.pin) || o.pin.ManagementUID != s.ManagementUID ||
		o.pin.SystemUID == s.ManagementUID || o.pin.SystemUID == "" || o.pin.KCPUID == "" ||
		o.pin.KCPUID != h.Objects["KubeadmControlPlane/"+o.owner.Spec.ControlPlaneRef.Name] {
		return errDenied
	}
	return nil
}

func (s site) reconcile(ctx context.Context, t approval.Target) error {
	var done core.ConfigMap
	key := client.ObjectKey{Namespace: s.Journal, Name: "closed-" + sum([]byte(t.UID))}
	if e := s.api.Get(ctx, key, &done); !apierrors.IsNotFound(e) {
		return e
	}
	o, err := s.original(ctx, t)
	if err != nil {
		return errDenied
	}
	reader := workload.Reader{Management: s.api, Authorize: o.store.AuthorizeWorkload}
	return reader.Deliver(o.scoped, &o.owner, &o.z, o.pin, func(raw []byte) error {
		var c configv1.Config
		if json.Unmarshal(raw, &c) != nil || len(c.AuthInfos) != 1 {
			return errDenied
		}
		u := c.AuthInfos[0].AuthInfo
		defer clear(u.ClientKeyData)
		cfg := &rest.Config{Host: "https://" + o.owner.Spec.ControlPlaneEndpoint.String(),
			Timeout: 5 * time.Second, Proxy: func(*http.Request) (*url.URL, error) { return nil, nil },
			WarningHandler: rest.NoWarnings{}, TLSClientConfig: rest.TLSClientConfig{
				CAData: o.pin.CA, CertData: u.ClientCertificateData, KeyData: u.ClientKeyData}}
		return s.once(ctx, o, cfg)
	})
}

func (s site) record(ctx context.Context, key string, val any) error {
	b, e := json.Marshal(val)
	if e != nil {
		return errDenied
	}
	cm := &core.ConfigMap{ObjectMeta: meta.ObjectMeta{Namespace: s.Journal, Name: key},
		Immutable: new(true), Data: map[string]string{"receipt": string(b)}}
	if e = s.api.Create(ctx, cm); e != nil && !apierrors.IsAlreadyExists(e) {
		return errDenied
	}
	var current core.ConfigMap
	if s.api.Get(ctx, client.ObjectKeyFromObject(cm), &current) != nil || current.DeletionTimestamp != nil ||
		current.Immutable == nil || !*current.Immutable || current.Data["receipt"] != string(b) {
		return errDenied
	}
	return nil
}

func (s site) evidence(ctx context.Context, t approval.Target) ([]gateway.Evidence, error) {
	key := client.ObjectKey{Namespace: s.SystemNamespace, Name: gateway.EvidenceName}
	rows, e := gateway.ReadEvidence(ctx, s.api, key, s.EvidenceUID)
	if e != nil {
		return nil, errDenied
	}
	return slices.DeleteFunc(rows, func(x gateway.Evidence) bool { return x.RequestUID != string(t.UID) }), nil
}

func (s site) approved(ctx context.Context, req *infra.ZStackClusterRequest) bool {
	var cm core.ConfigMap
	var e enrollment.Enrollment
	key := client.ObjectKey{Namespace: s.SystemNamespace, Name: "capz-site-enrollment"}
	if s.api.Get(ctx, key, &cm) != nil || cm.UID != s.EnrollmentUID || cm.DeletionTimestamp != nil ||
		!decode([]byte(cm.Data["enrollment.json"]), &e) || e != s.Enrollment {
		return false
	}
	var p infra.ZStackResourcePolicy
	b := e.Permit.Binding
	return s.api.Get(ctx, client.ObjectKey{Name: req.Spec.PolicyRef}, &p) == nil && p.Spec.Enabled &&
		p.DeletionTimestamp == nil && string(p.UID) == b.PolicyUID && p.Generation == b.PolicyGeneration &&
		p.Spec.IdentityRef.UID == b.ConnectionID && p.Spec.IdentityRef.Name == req.Spec.IdentityRef &&
		p.Spec.NamespaceSelector.Name == req.Namespace && p.Spec.ValidUntil.After(time.Now())
}

// Completion is durable, even if a later controller observation regresses
// status to Provisioning. The first maintenance completion already required
// zero bootstrap tokens. Never act on a token observed after that point.
func (s site) unfinished(ctx context.Context, uid types.UID) bool {
	var cm core.ConfigMap
	key := client.ObjectKey{Namespace: s.SystemNamespace, Name: mt.LedgerName}
	if s.api.Get(ctx, key, &cm) != nil || cm.UID != s.MaintenanceUID || cm.DeletionTimestamp != nil ||
		len(cm.BinaryData) != 0 {
		return false
	}
	for k, raw := range cm.Data {
		var r mt.Record
		if !decode([]byte(raw), &r) || !r.Valid() || k != r.Original.Subject.Delivery.Create.Binding.VMUUID ||
			r.RequestUID == string(uid) && r.Phase == mt.Complete {
			return false
		}
	}
	return true
}
