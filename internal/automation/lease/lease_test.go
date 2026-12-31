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

package lease

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	d "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
)

const (
	system    = "capz-system"
	host      = "10.20.0.10"
	networkID = "11111111111111111111111111111111"
	project   = "test-project"
	name      = "sample"
	cidr      = "10.20.0.0/24"
)

type authority struct{ err error }

func (a authority) CheckCurrent(context.Context, *approval.Plan) error { return a.err }

func fixture(platform c.Platform) (*approval.Plan, Reservation, Observation) {
	until := time.Now().Add(time.Hour)
	p := &approval.Plan{Generation: 1}
	p.Grant.Identity.Platform = infra.Platform(platform)
	p.Grant.Identity.Endpoint = "https://management.example"
	p.Grant.Identity.ServerVersion = "1.0"
	p.Grant.Identity.Credential.Name = "credential"
	p.Grant.Binding = webhook.SiteBinding{ConnectionID: "connection", PolicyUID: "policy"}
	p.Grant.Policy = infra.ZStackResourcePolicySpec{Project: project, NetworkID: networkID, AccountUUID: strings.Repeat("a", 32), AddressPool: host + "/32", EndpointMode: ExternalTCP}
	p.Request.Endpoint = d.Endpoint{Mode: ExternalTCP, Port: port}
	p.Request.Network = d.Network{ID: networkID, NodeCIDR: cidr, PodCIDR: "10.32.0.0/16", ServiceCIDR: "10.96.0.0/16"}
	p.Approvals.ValidUntil = until
	p.Approvals.Network = d.NetworkApproval{ManagementCIDR: "10.10.0.0/24", Ranges: []network.Range{{NetworkID: networkID, CIDR: cidr, Start: "10.20.0.100", End: "10.20.0.200", Gateway: "10.20.0.1"}}}
	f := Frontend{Site: site(p), Mode: ExternalTCP, Host: host, Port: port, ReservationID: "reservation", FrontendID: "listener-frontend", ListenerID: "listener", Owner: "network-admin"}
	r := Reservation{Frontend: f, Revision: "assignment-1", ValidUntil: until, Exclusive: true, PassThrough: true, DelegateMembers: true, RoutesVerified: true, IPSAN: host}
	o := Observation{Frontend: f, Revision: "inventory-1", ReservationRevision: r.Revision, ObservedAt: time.Now(), ValidUntil: until, NoOtherUsers: true, PublishersAbsent: true}
	return p, r, o
}

func TestEligibility(t *testing.T) {
	g := NewWithT(t)
	for _, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
		p, r, o := fixture(platform)
		report, verdict := VIPReport(platform)
		g.Expect(report).To(ContainSubstring(string(platform)))
		g.Expect(verdict).To(Equal("Blocked"))
		g.Expect(r.eligible(p)).To(BeTrue())
		p.Grant.Policy.EndpointMode = KubeVIP
		_, err := (Manager{}).Reserve(t.Context(), p)
		g.Expect(err).To(MatchError(ErrMode))
		p.Grant.Policy.EndpointMode = ExternalTCP
		for _, change := range []func(*Reservation){
			func(x *Reservation) { x.Project = "another" }, func(x *Reservation) { x.NetworkID = "other-network" },
			func(x *Reservation) { x.ConnectionID = "other" }, func(x *Reservation) { x.AccountUUID = "other" },
			func(x *Reservation) { x.Owner = "" }, func(x *Reservation) { x.Mode = KubeVIP },
			func(x *Reservation) { x.ValidUntil = time.Now() }, func(x *Reservation) { x.Port = 443 },
			func(x *Reservation) { x.Exclusive = false }, func(x *Reservation) { x.DelegateMembers = false },
			func(x *Reservation) { x.RoutesVerified = false }, func(x *Reservation) { x.PassThrough = false },
			func(x *Reservation) { x.IPSAN = "10.20.0.11" },
		} {
			x := r
			change(&x)
			g.Expect(x.eligible(p)).To(BeFalse())
		}
		for _, addr := range []string{"10.20.0.0", "10.20.0.255", "10.20.0.1", "10.20.0.105", "2001:db8::1"} {
			x := r
			x.Host, x.IPSAN = addr, addr
			p.Grant.Policy.AddressPool = addr + "/32"
			g.Expect(x.eligible(p)).To(BeFalse(), addr)
		}
		l := Lease{Frontend: r.Frontend, ReservationRevision: r.Revision, Binding: Binding{RequestUID: "ours"}}
		g.Expect(o.permits(l)).To(BeTrue())
		for _, change := range []func(*Observation){
			func(x *Observation) { x.NoOtherUsers = false }, func(x *Observation) { x.PublishersAbsent = false },
			func(x *Observation) { x.Revision = "" }, func(x *Observation) { x.ValidUntil = time.Now() },
			func(x *Observation) { x.ReservationRevision = "reassigned" }, func(x *Observation) { x.Publisher.RequestUID = "foreign" },
			func(x *Observation) { x.Fenced = l.Binding }, func(x *Observation) { x.ObservedAt = time.Now().Add(time.Hour) },
		} {
			x := o
			change(&x)
			g.Expect(x.permits(l)).To(BeFalse())
		}
	}
}

type changeDuringCheck func()

func (f changeDuringCheck) CheckCurrent(context.Context, *approval.Plan) error {
	f()
	return nil
}

type lostReply struct{ client.Writer }

func (w lostReply) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	if err := w.Writer.Update(ctx, obj, opts...); err != nil {
		return err
	}
	return errors.New("reply lost")
}

func encode(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func start(t *testing.T) func() client.Client {
	t.Helper()
	g := NewWithT(t)
	cache, err := exec.CommandContext(t.Context(), "go", "list", "-m", "-f", "{{.Dir}}", "sigs.k8s.io/cluster-api").Output()
	g.Expect(err).NotTo(HaveOccurred())
	root := strings.TrimSpace(string(cache))
	env := envtest.Environment{UseExistingCluster: new(false), ErrorIfCRDPathMissing: true, CRDDirectoryPaths: []string{"../../../config/crd/bases", filepath.Join(root, "core/config/crd/bases/cluster.x-k8s.io_clusters.yaml")}}
	cfg, err := env.Start()
	g.Expect(err).NotTo(HaveOccurred())
	t.Cleanup(func() { g.Expect(env.Stop()).To(Succeed()) })
	scheme := runtime.NewScheme()
	g.Expect(core.AddToScheme(scheme)).To(Succeed())
	g.Expect(infra.AddToScheme(scheme)).To(Succeed())
	g.Expect(capi.AddToScheme(scheme)).To(Succeed())
	return func() client.Client {
		api, err := client.New(cfg, client.Options{Scheme: scheme})
		g.Expect(err).NotTo(HaveOccurred())
		return api
	}
}

func TestPersistentLease(t *testing.T) {
	g := NewWithT(t)
	ctx := t.Context()
	newClient := start(t)
	api := newClient()
	create := func(o client.Object) { g.Expect(api.Create(ctx, o)).To(Succeed()) }
	manager := func() Manager {
		other := newClient()
		return Manager{Reader: other, Writer: other, SystemNamespace: system, Authority: authority{}}
	}
	create(&core.Namespace{ObjectMeta: meta.ObjectMeta{Name: system}})
	var plans [2]*approval.Plan
	var requests [2]*infra.ZStackClusterRequest
	for i, ns := range []string{"team-one", "team-two"} {
		create(&core.Namespace{ObjectMeta: meta.ObjectMeta{Name: ns}})
		p, _, _ := fixture(c.Cloud)
		p.Grant.Binding.PolicyUID = ns
		if i == 1 {
			p.Grant.Policy.AddressPool = "10.20.0.8/29"
		}
		owner := webhook.RequestOwner{Principal: ns, ConnectionID: p.Grant.Binding.ConnectionID, PolicyUID: ns}
		req := &infra.ZStackClusterRequest{ObjectMeta: meta.ObjectMeta{Namespace: ns, Name: name, Annotations: map[string]string{infra.RequestOwnerAnnotation: encode(t, owner)}, Finalizers: []string{infra.RequestFinalizer}},
			Spec: infra.ZStackClusterRequestSpec{IdentityRef: "site", PolicyRef: ns, KubernetesVersion: "v1.37.4", ControlPlaneReplicas: 1, WorkerReplicas: 1}}
		create(req)
		p.Target = approval.Target{Key: client.ObjectKeyFromObject(req), UID: req.UID}
		plans[i], requests[i] = p, req
	}
	_, r, o := fixture(c.Cloud)
	config := func(key string, value any) *core.ConfigMap {
		cm := &core.ConfigMap{ObjectMeta: meta.ObjectMeta{Namespace: system, Name: key}, Data: map[string]string{dataKey: encode(t, value)}}
		create(cm)
		return cm
	}
	update := func(cm *core.ConfigMap, value any) {
		cm.Data[dataKey] = encode(t, value)
		g.Expect(api.Update(ctx, cm)).To(Succeed())
	}
	ipam := config(IPAMName, map[string]Reservation{host: r})
	stock := config(ProviderName, map[string]Observation{host: o})
	_, err := manager().Reserve(ctx, plans[0])
	g.Expect(err).To(MatchError(ErrLedger))
	book := config(LedgerName, ledger{Holds: map[types.UID]Lease{}})
	_, err = manager().Current(ctx, plans[0])
	g.Expect(err).To(MatchError(ErrOwner))
	during := manager()
	during.Authority = changeDuringCheck(func() {
		r.Revision = "assignment-2"
		update(ipam, map[string]Reservation{host: r})
	})
	_, err = during.Reserve(ctx, plans[0])
	g.Expect(err).To(MatchError(ErrEvidence))
	_, err = manager().Reserve(ctx, plans[0])
	g.Expect(err).To(MatchError(ErrUnavailable))
	o.ReservationRevision = r.Revision
	update(stock, map[string]Observation{host: o})
	var wg sync.WaitGroup
	var results [2]Lease
	var errs [2]error
	ready := make(chan struct{})
	for i, p := range plans {
		m := manager()
		wg.Go(func() { <-ready; results[i], errs[i] = m.Reserve(ctx, p) })
	}
	close(ready)
	wg.Wait()
	winner := 0
	if errs[0] != nil {
		winner = 1
	}
	loser := 1 - winner
	g.Expect(errs[winner]).NotTo(HaveOccurred())
	g.Expect(errs[loser]).To(MatchError(ErrUnavailable))
	p, req, l := plans[winner], requests[winner], results[winner]
	m := manager()
	restored, err := m.Reserve(ctx, p)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(restored).To(Equal(l))
	g.Expect(l.Approval().ExternalID).To(BeEmpty())
	p.Request.Endpoint.Host = "10.20.0.11"
	_, err = m.Current(ctx, p)
	g.Expect(err).To(MatchError(ErrUnavailable))
	p.Request.Endpoint.Host = host
	wrong := m
	wrong.Authority = authority{err: approval.ErrChanged}
	_, err = wrong.Current(ctx, p)
	g.Expect(err).To(MatchError(ErrOwner))
	blocked := r
	blocked.ValidUntil = time.Now().Add(-time.Hour)
	update(ipam, map[string]Reservation{host: blocked})
	_, err = m.Current(ctx, p)
	g.Expect(err).To(MatchError(ErrUnavailable))
	update(ipam, map[string]Reservation{host: r})
	_, err = m.Reserve(ctx, plans[loser])
	g.Expect(err).To(MatchError(ErrUnavailable))
	bound, cluster, z := bind(t, m, p, l, api)
	g.Expect(m.Release(ctx, p.Target)).To(MatchError(ErrOwner))
	g.Expect(api.Delete(ctx, req)).To(Succeed())
	m.Authority = nil
	retired, err := m.Retiring(ctx, p.Target)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(retired).To(Equal(bound))
	g.Expect(m.Release(ctx, p.Target)).To(MatchError(ErrEvidence))
	o.Fenced = bound.Binding
	o.ObservedAt = bound.BoundAt
	update(stock, map[string]Observation{host: o})
	g.Expect(m.Release(ctx, p.Target)).To(MatchError(ErrEvidence))
	o.ObservedAt = time.Now()
	o.Fenced.RequestUID = "unknown"
	update(stock, map[string]Observation{host: o})
	g.Expect(m.Release(ctx, p.Target)).To(MatchError(ErrEvidence))
	o.Fenced = bound.Binding
	o.PublishersAbsent = false
	update(stock, map[string]Observation{host: o})
	g.Expect(m.Release(ctx, p.Target)).To(MatchError(ErrEvidence))
	o.PublishersAbsent = true
	update(stock, map[string]Observation{host: o})
	g.Expect(m.Release(ctx, p.Target)).To(MatchError(ErrOwner))
	g.Expect(api.Delete(ctx, cluster)).To(Succeed())
	g.Expect(api.Delete(ctx, z)).To(Succeed())
	g.Expect(m.Release(ctx, p.Target)).To(Succeed())
	g.Expect(m.Release(ctx, p.Target)).To(Succeed())
	prior := ipam.ResourceVersion
	g.Expect(api.Get(ctx, client.ObjectKeyFromObject(ipam), ipam)).To(Succeed())
	g.Expect(ipam.ResourceVersion).To(Equal(prior))
	next := manager()
	_, err = next.Reserve(ctx, plans[loser])
	g.Expect(err).To(MatchError(ErrUnavailable))
	o.Fenced = Binding{}
	o.ObservedAt = time.Now()
	update(stock, map[string]Observation{host: o})
	next.Writer = lostReply{next.Writer}
	_, err = next.Reserve(ctx, plans[loser])
	g.Expect(err).To(MatchError(ErrLedger))
	held, err := manager().Current(ctx, plans[loser])
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(held.RequestUID).To(Equal(plans[loser].Target.UID))
	old := p.Target
	g.Expect(api.Get(ctx, old.Key, req)).To(Succeed())
	req.Finalizers = nil
	g.Expect(api.Update(ctx, req)).To(Succeed())
	replacement := &infra.ZStackClusterRequest{ObjectMeta: meta.ObjectMeta{Namespace: req.Namespace, Name: req.Name, Annotations: req.Annotations, Finalizers: []string{infra.RequestFinalizer}}, Spec: req.Spec}
	create(replacement)
	g.Expect(m.Release(ctx, old)).To(MatchError(ErrOwner))
	p.Target.UID = replacement.UID
	_, err = manager().Reserve(ctx, p)
	g.Expect(err).To(MatchError(ErrUnavailable))
	// Cancellation before Submit still requires a current, request-specific fence.
	g.Expect(api.Delete(ctx, requests[loser])).To(Succeed())
	g.Expect(m.Release(ctx, plans[loser].Target)).To(MatchError(ErrEvidence))
	o.Fenced = held.Binding
	o.ObservedAt = time.Now()
	update(stock, map[string]Observation{host: o})
	g.Expect(m.Release(ctx, plans[loser].Target)).To(Succeed())
	g.Expect(api.Get(ctx, client.ObjectKeyFromObject(book), book)).To(Succeed())
	book.Data[dataKey] = `{"holds":{},"holds":{}}`
	g.Expect(api.Update(ctx, book)).To(Succeed())
	_, err = manager().Reserve(ctx, plans[loser])
	g.Expect(err).To(MatchError(ErrLedger))
}

func bind(t *testing.T, m Manager, p *approval.Plan, l Lease, api client.Client) (Lease, *capi.Cluster, *infra.ZStackCluster) {
	t.Helper()
	g := NewWithT(t)
	ctx := t.Context()
	declaration := "sha256:" + strings.Repeat("a", 64)
	annotations := map[string]string{deliveryPrefix + "principal": "principal", deliveryPrefix + "request": declaration}
	cluster := &capi.Cluster{ObjectMeta: meta.ObjectMeta{Namespace: l.Namespace, Name: l.Name, Annotations: annotations}, Spec: capi.ClusterSpec{
		InfrastructureRef:    capi.ContractVersionedObjectReference{Kind: "ZStackCluster", APIGroup: infra.SchemeGroupVersion.Group, Name: l.Name},
		ControlPlaneEndpoint: capi.APIEndpoint{Host: l.Host, Port: port}}}
	g.Expect(api.Create(ctx, cluster)).To(Succeed())
	annotations[deliveryPrefix+"cluster"] = string(cluster.UID)
	z := &infra.ZStackCluster{ObjectMeta: meta.ObjectMeta{Namespace: l.Namespace, Name: l.Name, Annotations: annotations}, Spec: infra.ZStackClusterSpec{Platform: infra.Platform(l.Platform), ConnectionSecret: l.ConnectionSecret, Project: l.Project, NetworkID: l.NetworkID, EndpointPolicy: infra.EndpointExternal}}
	g.Expect(api.Create(ctx, z)).To(Succeed())
	bad := Receipt{RequestUID: l.RequestUID, Declaration: declaration, Submission: d.Submission{ClusterUID: "not-ours", InfrastructureUID: z.UID}}
	_, err := m.Bind(ctx, p, bad)
	g.Expect(err).To(MatchError(ErrOwner))
	s := Receipt{RequestUID: l.RequestUID, Declaration: declaration, Submission: d.Submission{ClusterUID: cluster.UID, InfrastructureUID: z.UID}}
	foreign := s
	foreign.RequestUID = "other-request"
	_, err = m.Bind(ctx, p, foreign)
	g.Expect(err).To(MatchError(ErrOwner))
	foreign = s
	foreign.Declaration = "sha256:" + strings.Repeat("b", 64)
	_, err = m.Bind(ctx, p, foreign)
	g.Expect(err).To(MatchError(ErrOwner))
	bound, err := m.Bind(ctx, p, s)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(bound.Approval().ExternalID).To(HaveLen(64))
	g.Expect(bound.Target().Key.ClusterUID).To(Equal(string(cluster.UID)))
	_, err = m.Bind(ctx, p, bad)
	g.Expect(err).To(MatchError(ErrOwner))
	restored, err := m.Current(ctx, p)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(restored).To(Equal(bound))
	return bound, cluster, z
}
