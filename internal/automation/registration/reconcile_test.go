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

package registration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	auth "k8s.io/api/authentication/v1"
	core "k8s.io/api/core/v1"
	rbac "k8s.io/api/rbac/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/rest"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/vip"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	d "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
)

const (
	firstTeam     = "team-a"
	revisionField = "revision"
	site          = "operator"
	account       = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	user          = "ffffffffffffffffffffffffffffffff"
	networkID     = "11111111111111111111111111111111"
	imageID       = "22222222222222222222222222222222"
	sessionID     = "55555555555555555555555555555555"
	rangeJSON     = `{"uuid":"66666666666666666666666666666666","l3NetworkUuid":"11111111111111111111111111111111","networkCidr":"10.20.0.0/24","startIp":"10.20.0.100","endIp":"10.20.0.200","gateway":"10.20.0.1","ipVersion":4}`
)

type backend struct {
	platform                c.Platform
	version                 string
	fault                   atomic.Value
	logins, logouts, writes atomic.Int32
}

func (b *backend) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/zstack/v1/")
	fault, _ := b.fault.Load().(string)
	login, sub := "accounts/users/login", user
	if b.platform == c.ZSvirt {
		login, sub = "accounts/login", ""
	}
	if path == login && r.Method == "PUT" {
		b.logins.Add(1)
		project := account
		if fault == "account" {
			project = user
		}
		_, _ = fmt.Fprintf(w, `{"inventory":{"uuid":%q,"accountUuid":%q,"userUuid":%q}}`, sessionID, project, sub)
		return
	}
	if r.Header.Get("Authorization") != "OAuth "+sessionID {
		w.WriteHeader(403)
		return
	}
	if path == "accounts/sessions/"+sessionID && r.Method == "DELETE" {
		b.logouts.Add(1)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if path == "management-nodes/actions" && r.Method == "PUT" {
		_, _ = fmt.Fprintf(w, `{"version":%q}`, b.version)
		return
	}
	if r.Method != "GET" {
		b.writes.Add(1)
		w.WriteHeader(403)
		return
	}
	q := r.URL.Query().Get("q")
	var row string
	switch path {
	case "accounts":
		row = fmt.Sprintf(`{"uuid":%q,"state":"Enabled","type":"Normal"}`, account)
	case "images":
		id := imageID
		if fault == "interrupted" {
			http.Error(w, "sensitive", http.StatusServiceUnavailable)
			return
		}
		if fault == "image" {
			id = user
		}
		row = fmt.Sprintf(`{"uuid":%q,"state":"Enabled","status":"Ready","size":21474836480,"architecture":"x86_64","format":"qcow2","mediaType":"RootVolumeTemplate"}`, id)
	case "instance-offerings":
		row = fmt.Sprintf(`{"uuid":%q,"state":"Enabled","cpuNum":2,"memorySize":4294967296}`, strings.TrimPrefix(q, "uuid="))
	case "l3-networks":
		row = fmt.Sprintf(`{"uuid":%q,"state":"Enabled","type":"L3BasicNetwork","category":"Private","ipVersion":4,"system":false,"enableIPAM":true,"ipRanges":[%s],"networkServices":[{"l3NetworkUuid":%q,"networkServiceProviderUuid":%q,"networkServiceType":"DHCP"},{"l3NetworkUuid":%q,"networkServiceProviderUuid":%q,"networkServiceType":"Userdata"}]}`, networkID, rangeJSON, networkID, user, networkID, user)
	case "l3-networks/ip-ranges":
		row = rangeJSON
		if fault == "range" {
			row = strings.Replace(row, "10.20.0.100", "10.20.0.110", 1)
		}
	default:
		w.WriteHeader(404)
		return
	}
	if q == "" || r.URL.Query().Get("replyWithCount") != "true" {
		w.WriteHeader(403)
		return
	}
	if fault == "partial" && path == "instance-offerings" {
		_, _ = fmt.Fprintf(w, `{"inventories":[%s],"total":2}`, row)
		return
	}
	_, _ = fmt.Fprintf(w, `{"inventories":[%s],"total":1}`, row)
}

func decode(s string, v any) bool { return json.Unmarshal([]byte(s), v) == nil }
func TestManagedSubmission(t *testing.T) {
	for _, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
		t.Run(string(platform), func(t *testing.T) { run(t, platform, false) })
	}
}
func TestDelegatedSubmission(t *testing.T) { run(t, c.Cloud, true) }

func submitAccount(t *testing.T, cfg *rest.Config) (client.Client, d.Submitter) {
	t.Helper()
	g := NewWithT(t)
	api, err := client.New(cfg, client.Options{})
	g.Expect(err).NotTo(HaveOccurred())
	ctx := t.Context()
	sa := &core.ServiceAccount{ObjectMeta: meta.ObjectMeta{Name: "submit", Namespace: firstTeam}}
	g.Expect(api.Create(ctx, sa)).To(Succeed())
	raw, err := os.ReadFile("../../../config/automation/tenant.yaml")
	g.Expect(err).NotTo(HaveOccurred())
	decode := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(raw), 4096)
	for {
		var role rbac.Role
		g.Expect(decode.Decode(&role)).To(Succeed())
		if role.Name != "capz-registered-submitter" {
			continue
		}
		role.Namespace = firstTeam
		g.Expect(api.Create(ctx, &role)).To(Succeed())
		g.Expect(api.Create(ctx, &rbac.RoleBinding{ObjectMeta: meta.ObjectMeta{Name: role.Name, Namespace: firstTeam}, RoleRef: rbac.RoleRef{APIGroup: rbac.GroupName, Kind: "Role", Name: role.Name}, Subjects: []rbac.Subject{{Kind: "ServiceAccount", Namespace: firstTeam, Name: sa.Name}}})).To(Succeed())
		break
	}
	token := &auth.TokenRequest{}
	g.Expect(api.SubResource("token").Create(ctx, sa, token)).To(Succeed())
	scoped := rest.AnonymousClientConfig(cfg)
	scoped.BearerToken = token.Status.Token
	actor, err := client.New(scoped, client.Options{})
	g.Expect(err).NotTo(HaveOccurred())
	return actor, d.Submitter{Name: sa.Name, UID: string(sa.UID)}
}
func run(t *testing.T, platform c.Platform, delegated bool) {
	g := NewWithT(t)
	scheme := runtime.NewScheme()
	g.Expect(core.AddToScheme(scheme)).To(Succeed())
	g.Expect(infra.AddToScheme(scheme)).To(Succeed())
	g.Expect(capi.AddToScheme(scheme)).To(Succeed())
	cache, err := exec.CommandContext(t.Context(), "go", "list", "-m", "-f", "{{.Dir}}", "sigs.k8s.io/cluster-api").Output()
	g.Expect(err).NotTo(HaveOccurred())
	crd := func(dir, name string) string {
		return filepath.Join(strings.TrimSpace(string(cache)), dir, "config/crd/bases", name+".yaml")
	}
	env := envtest.Environment{UseExistingCluster: new(false), CRDDirectoryPaths: []string{"../../../config/crd/bases", crd("core", "cluster.x-k8s.io_clusters"), crd("core", "cluster.x-k8s.io_machinedeployments"), crd("bootstrap/kubeadm", "bootstrap.cluster.x-k8s.io_kubeadmconfigtemplates"), crd("controlplane/kubeadm", "controlplane.cluster.x-k8s.io_kubeadmcontrolplanes")}, ErrorIfCRDPathMissing: true}
	cfg, err := env.Start()
	g.Expect(err).NotTo(HaveOccurred())
	cfg.QPS, cfg.Burst = 300, 450
	t.Cleanup(func() { g.Expect(env.Stop()).To(Succeed()) })
	newAPI := func() client.Client {
		api, err := client.New(cfg, client.Options{Scheme: scheme})
		g.Expect(err).NotTo(HaveOccurred())
		return api
	}
	api := newAPI()
	ctx := t.Context()
	for _, namespace := range []string{site, firstTeam, "team-b"} {
		g.Expect(api.Create(ctx, &core.Namespace{ObjectMeta: meta.ObjectMeta{Name: namespace}})).To(Succeed())
	}
	budget := approval.Budget{Project: "project-a", Nodes: 3, ValidUntil: time.Now().Add(time.Hour)}
	cm := &core.ConfigMap{ObjectMeta: meta.ObjectMeta{Name: approval.LedgerName, Namespace: site}, Data: map[string]string{"ledger.json": encoded(t, map[string]any{revisionField: 0, "budgets": map[string]approval.Budget{"cloud/" + account: budget, "zsvirt/" + account: budget}, "holds": map[string]any{}})}}
	g.Expect(api.Create(ctx, cm)).To(Succeed())
	actorcfg := rest.CopyConfig(cfg)
	actorcfg.Impersonate = rest.ImpersonationConfig{UserName: firstTeam, UID: "team-a-uid", Groups: []string{"system:masters"}}
	actor, err := client.New(actorcfg, client.Options{})
	g.Expect(err).NotTo(HaveOccurred())
	writer := actor
	var subject d.Submitter
	if delegated {
		writer, subject = submitAccount(t, cfg)
	}
	testPlatform(t, api, newAPI(), actor, writer, subject, platform)
}
func encoded(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func testPlatform(t *testing.T, api, other, actor, writer client.Client, subject d.Submitter, platform c.Platform) {
	g, ctx := NewWithT(t), t.Context()
	create := func(obj client.Object) { t.Helper(); g.Expect(api.Create(ctx, obj)).To(Succeed()) }
	key := func(name string) meta.ObjectMeta {
		return meta.ObjectMeta{Namespace: site, Name: name + "-" + string(platform)}
	}
	ref := func(obj client.Object) infra.SiteReference {
		return infra.SiteReference{Name: obj.GetName(), UID: string(obj.GetUID())}
	}
	b := &backend{platform: platform, version: "5.5.31"}
	sdk, sub, secret := "v0.0.10", user, `{"accountName":"demo","userName":"sub","password":"synthetic"}`
	if platform == c.ZSvirt {
		b.version = "1.2.0.62"
		sdk = "v1.2.0"
		sub = ""
		secret = `{"accountName":"demo","password":"synthetic"}`
	}
	srv := httptest.NewTLSServer(b)
	defer srv.Close()
	ca := &core.Secret{ObjectMeta: key("ca"), Data: map[string][]byte{"ca.crt": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})}}
	login := &core.Secret{ObjectMeta: key("login"), Data: map[string][]byte{"credentials": []byte(secret)}}
	create(ca)
	create(login)
	id := &infra.ZStackClusterIdentity{ObjectMeta: meta.ObjectMeta{Name: string(platform)}, Spec: infra.ZStackClusterIdentitySpec{Platform: infra.Platform(platform), Endpoint: srv.URL, ServerVersion: b.version, CA: ref(ca), CAResourceVersion: ca.ResourceVersion, Credential: ref(login)}}
	create(id)
	expiry := time.Now().Add(time.Hour)
	var requests [2]*infra.ZStackClusterRequest
	var targets [2]approval.Target
	for i, ns := range []string{firstTeam, "team-b"} {
		tenant := &core.Namespace{}
		g.Expect(api.Get(ctx, client.ObjectKey{Name: ns}, tenant)).To(Succeed())
		p := &infra.ZStackResourcePolicy{ObjectMeta: meta.ObjectMeta{Name: ns + "-" + string(platform)}, Spec: infra.ZStackResourcePolicySpec{
			IdentityRef: ref(id), NamespaceSelector: ref(tenant), Project: "project-a", AccountUUID: account, NetworkID: networkID, ImageID: imageID, KubernetesVersion: "v1.37.4", NodeQuota: 5, EndpointMode: "ExternalTCP", AddressPool: "10.20.0.10/32", Retirement: "Delay", Enabled: true, ValidUntil: meta.NewTime(expiry)}}
		create(p)
		raw, err := os.ReadFile("../../delivery/testdata/approvals.json")
		g.Expect(err).NotTo(HaveOccurred())
		var a d.Approvals
		g.Expect(decode(string(raw), &a)).To(BeTrue())
		// Synthetic release facts only for the isolated TLS fixture.
		a.Catalog.Synthetic = false
		a.Artifact.Synthetic = false
		m := &a.Artifact.PlatformImport
		m.ConnectionID, m.Platform, m.Namespace, m.ConnectionSecret = string(id.UID), platform, ns, login.Name
		a.Catalog.Imports[0].Mapping = *m
		a.Network.Ranges[0].Start = "10.20.0.100"
		log := approval.LogReport{Platform: platform, ConnectionID: string(id.UID), Project: p.Spec.Project, Account: account, NetworkID: networkID, Server: b.version, SDK: sdk, Access: "Gateway", ImageID: imageID, ImageDigest: a.Artifact.BuildOutput.FileDigest,
			PlatformImageDigest: "sha256:" + strings.Repeat("1", 64), ConfigurationDigest: "sha256:" + strings.Repeat("2", 64), ScannedAt: time.Now().Add(-time.Minute), ValidUntil: expiry, NoSensitiveOutput: true}
		profile := approval.Profile{PolicyGeneration: p.Generation, UserUUID: sub, TemplateDigest: a.TemplateDigest, ConfigurationDigest: log.ConfigurationDigest, PlatformImageDigest: log.PlatformImageDigest,
			ValidUntil: expiry, LogDigest: fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(encoded(t, log)))), ControlPlane: a.ControlPlane, Workers: a.Workers, NodeCIDR: "10.20.0.0/24", PodCIDR: "10.32.0.0/16", ServiceCIDR: "10.96.0.0/16",
			Network: a.Network, Artifact: a.Artifact, Catalog: a.Catalog, Inventory: a.Inventory}
		cm := &core.ConfigMap{ObjectMeta: meta.ObjectMeta{Namespace: site, Name: "capz-profile-" + string(p.UID)}, Data: map[string]string{"profile.json": encoded(t, profile), "log.json": encoded(t, log)}}
		create(cm)
		owner := webhook.RequestOwner{Principal: ns, PrincipalUID: ns + "-uid", ConnectionID: string(id.UID), PolicyUID: string(p.UID)}
		obj := &infra.ZStackClusterRequest{ObjectMeta: meta.ObjectMeta{Name: "demo-" + string(platform), Namespace: ns, Annotations: map[string]string{infra.RequestOwnerAnnotation: encoded(t, owner)}, Finalizers: []string{infra.RequestFinalizer}}, Spec: infra.ZStackClusterRequestSpec{IdentityRef: id.Name, PolicyRef: p.Name, KubernetesVersion: p.Spec.KubernetesVersion, ControlPlaneReplicas: 1, WorkerReplicas: 2}}
		create(obj)
		requests[i] = obj
		targets[i] = approval.Target{Key: client.ObjectKeyFromObject(obj), UID: obj.UID}
	}
	r := approval.Resolver{Reader: api, Writer: api, SystemNamespace: site}
	mgr := lease.Manager{Reader: other, Writer: other, SystemNamespace: site, Authority: &r}
	p, err := r.Prepare(ctx, targets[0])
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(vip.CheckMode(platform, p.Grant.Policy.EndpointMode)).To(Succeed())
	f := lease.Frontend{Site: lease.Site{Platform: platform, ServerVersion: b.version, ConnectionID: string(id.UID), AccountUUID: account, Project: p.Request.Project, NetworkID: networkID},
		Mode: lease.ExternalTCP, Host: "10.20.0.10", Port: 6443, ReservationID: "reservation", FrontendID: "frontend", ListenerID: "listener", Owner: "network"}
	ipam := lease.Reservation{Frontend: f, Revision: "v1", ValidUntil: expiry, Exclusive: true, PassThrough: true, DelegateMembers: true, RoutesVerified: true, IPSAN: f.Host}
	obs := lease.Observation{Frontend: f, Revision: "r1", ReservationRevision: "v1", ObservedAt: time.Now(), ValidUntil: expiry, NoOtherUsers: true, PublishersAbsent: true}
	config := func(name string, v any) {
		create(&core.ConfigMap{ObjectMeta: meta.ObjectMeta{Namespace: site, Name: name}, Data: map[string]string{"records.json": encoded(t, v)}})
	}
	config(lease.IPAMName, map[string]lease.Reservation{f.Host: ipam})
	config(lease.ProviderName, map[string]lease.Observation{f.Host: obs})
	config(lease.LedgerName, map[string]any{revisionField: 0, "holds": map[string]any{}})
	l, err := mgr.Reserve(ctx, p)
	g.Expect(err).NotTo(HaveOccurred())
	p, err = r.ForSubmission(ctx, p, l.Approval())
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(vip.CheckSubmission(ctx, mgr, p)).To(Succeed())
	t.Log("verified real approval and address against synthetic site")
	template, err := os.ReadFile("../../../templates/cluster-template.yaml")
	g.Expect(err).NotTo(HaveOccurred())
	volume := &core.Secret{ObjectMeta: meta.ObjectMeta{Name: SecretName, Namespace: site}, Type: core.SecretTypeOpaque, Data: map[string][]byte{ledgerKey: []byte("{}"), documentKey: []byte(`{"version":2,"grants":[]}`)}}
	create(volume)
	var blocked, fenced bool
	rec := Reconciler{Resolver: r, Actor: writer, Submitter: subject, SecretUID: volume.UID, Template: template,
		Resolve: func(_ context.Context, p *approval.Plan, l lease.Lease) (Permit, error) {
			if blocked && l.ClusterUID != "" {
				return Permit{}, ErrGrant
			}
			return Permit{Binding: p.Grant.Binding, ApprovalID: "gateway", Capabilities: c.Allowed, LogDigest: p.LogDigest, ValidUntil: expiry, LogValidUntil: p.Report.ValidUntil, ReservationRevision: l.ReservationRevision, CAPZLogs: true, ProtectedBindings: true, MetadataIsolated: true, DeliveryVerified: true, MaxBootstrapBytes: 4096}, nil
		}, Fence: func(context.Context, History) error { fenced = true; return nil }}
	ref0 := targets[0]
	wrong := rec
	wrong.Actor = api
	_, err = wrong.Reconcile(ctx, ref0)
	g.Expect(err).To(HaveOccurred())
	disconnected := rec
	disconnected.Resolver.Writer = lostReply{Writer: api}
	_, err = disconnected.Reconcile(ctx, ref0)
	g.Expect(err).To(MatchError(ErrLedger))
	partial, err := rec.ReadOriginal(ctx, ref0)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(partial.Objects).To(HaveLen(2))
	blocked = true
	_, err = rec.Reconcile(ctx, ref0)
	g.Expect(err).To(MatchError(ErrGrant))
	h, err := rec.ReadOriginal(ctx, ref0)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(h.Objects).To(HaveLen(7))
	for key, uid := range partial.Objects {
		g.Expect(h.Objects[key]).To(Equal(uid))
	}
	g.Expect(h.ClusterUID).NotTo(BeEmpty())
	g.Expect(h.InfrastructureUID).NotTo(BeEmpty())
	g.Expect(h.Revision).To(BeEmpty())
	blocked = false
	published, err := rec.Reconcile(ctx, ref0)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(published.Objects).To(Equal(h.Objects))
	g.Expect(published.ExternalID).To(HaveLen(64))
	g.Expect(rec.CurrentPublication(ctx, string(ref0.UID), published.Revision)).To(BeTrue())
	plan, held, current := rec.CurrentPlan(ctx, string(ref0.UID), published.Revision)
	g.Expect(current).To(BeTrue())
	g.Expect(plan.Target).To(Equal(ref0))
	g.Expect(plan.Approvals.Endpoint).To(Equal(held.Approval()))
	g.Expect(held.ClusterUID).To(Equal(published.ClusterUID))
	g.Expect(held.InfrastructureUID).To(Equal(published.InfrastructureUID))
	// Pin the original publication, including fields outside the projection.
	// Replacing only the historical object set must also fail at the final read.
	first, err := rec.ReadOriginal(ctx, ref0)
	g.Expect(err).NotTo(HaveOccurred())
	tracked := rec
	reads := &publicationReads{Reader: api}
	tracked.Resolver.Reader = reads
	_, _, valid := tracked.CurrentPlanFor(ctx, first)
	g.Expect(valid).To(BeTrue())
	g.Expect(reads.leases).To(Equal(2))
	g.Expect(reads.publications).To(Equal(2))
	changed := first
	changed.ExternalID = "different"
	_, _, valid = rec.CurrentPlanFor(ctx, changed)
	g.Expect(valid).To(BeFalse())
	reads.replace = true
	reads.publications = 0
	_, _, valid = tracked.CurrentPlanFor(ctx, first)
	g.Expect(valid).To(BeFalse())
	g.Expect(reads.publications).To(Equal(2))
	reads.publications = 0
	g.Expect(tracked.CurrentPublication(ctx, string(ref0.UID), first.Revision)).To(BeFalse())

	// A single fresh catalog check per published read. A later outage
	// must invalidate it even when the registration revision is unchanged.
	online := rec
	calls := 0
	online.Resolver.Catalog = func(_ context.Context, target approval.Target, q cloud.CatalogQuery) error {
		calls++
		if calls != 1 || target != ref0 || q.AccountUUID != account {
			return approval.ErrCatalog
		}
		return nil
	}
	g.Expect(online.CurrentPublication(ctx, string(ref0.UID), published.Revision)).To(BeTrue())
	g.Expect(calls).To(Equal(1))
	g.Expect(online.CurrentPublication(ctx, string(ref0.UID), published.Revision)).To(BeFalse())
	g.Expect(calls).To(Equal(2))
	missing, empty, current := rec.CurrentPlan(ctx, string(ref0.UID), "wrong-revision")
	g.Expect(current).To(BeFalse())
	g.Expect(missing).To(BeNil())
	g.Expect(empty).To(BeZero())
	g.Expect(published.Until.After(time.Now().Add(5 * time.Minute))).To(BeTrue())
	g.Expect(api.Get(ctx, client.ObjectKeyFromObject(volume), volume)).To(Succeed())
	oldRV := volume.ResourceVersion
	again, err := rec.Reconcile(ctx, ref0)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(again.Revision).To(Equal(published.Revision))
	g.Expect(again.Until.Equal(published.Until)).To(BeTrue())
	g.Expect(api.Get(ctx, client.ObjectKeyFromObject(volume), volume)).To(Succeed())
	g.Expect(volume.ResourceVersion).To(Equal(oldRV))
	p, err = r.Prepare(ctx, ref0)
	g.Expect(err).NotTo(HaveOccurred())
	l, err = mgr.Current(ctx, p)
	g.Expect(err).NotTo(HaveOccurred())
	p, err = r.ForSubmission(ctx, p, l.Approval())
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(p.Approvals.ValidUntil.After(time.Now().Add(time.Minute))).To(BeFalse())
	g.Expect(p.PublicationUntil.Before(published.Until)).To(BeFalse())
	stale := *p
	stale.Approvals.ValidUntil = time.Now().Add(-time.Second)
	g.Expect(rec.Resolver.CheckCurrent(ctx, &stale)).To(MatchError(approval.ErrExpired))
	stale = *p
	stale.PublicationUntil = time.Now().Add(-time.Second)
	_, staleErr := rec.check(ctx, &stale, l)
	g.Expect(staleErr).To(MatchError(ErrGrant))
	// Legacy Submit has no protected dual UID journal and must still reject the gap.
	_, err = d.Submit(ctx, actor, p.Request, p.Approvals, template, filepath.Join(t.TempDir(), "receipt"))
	g.Expect(err).To(MatchError("name: NameConflict"))
	wrongUID := d.Journal{Original: h.Original, Objects: h.Objects, BoundInfrastructure: types.UID("wrong"), Declaration: h.Declaration, Checkpoint: func(context.Context, string, map[string]types.UID) error { return nil }}
	_, err = d.SubmitManaged(ctx, actor, p.Request, p.Approvals, template, wrongUID)
	g.Expect(err).To(HaveOccurred())
	z := &infra.ZStackCluster{}
	g.Expect(api.Get(ctx, p.Target.Key, z)).To(Succeed())
	binding := cluster.Binding{Policy: infra.EndpointExternal, ExternalID: published.ExternalID, Endpoint: capi.APIEndpoint{Host: f.Host, Port: f.Port}, Key: l.Target().Key}
	raw, err := binding.Encode()
	g.Expect(err).NotTo(HaveOccurred())
	z.Annotations[infra.ClusterBindingAnnotation] = raw
	g.Expect(api.Update(ctx, z)).To(Succeed())
	obj := requests[0]
	obj.Spec.WorkerReplicas = 1
	g.Expect(api.Update(ctx, obj)).To(Succeed())
	replay, err := rec.Reconcile(ctx, ref0)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(replay.Revision).To(Equal(published.Revision))
	g.Expect(replay.Original).To(Equal(h.Original))
	g.Expect(replay.Objects).To(Equal(h.Objects))
	g.Expect(replay.Declaration).To(Equal(h.Declaration))
	// Replace only the resourceVersion of the same credential, never its UID.
	login.Labels = map[string]string{revisionField: "2"}
	g.Expect(api.Update(ctx, login)).To(Succeed())
	g.Expect(rec.CurrentPublication(ctx, string(ref0.UID), replay.Revision)).To(BeFalse())
	renewed, err := rec.Reconcile(ctx, ref0)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(fenced).To(BeTrue())
	g.Expect(renewed.Binding.CredentialResourceVersion).To(Equal(login.ResourceVersion))
	g.Expect(rec.Withdraw(ctx, ref0, replay.Revision)).To(MatchError(ErrOwner))
	blocked = true
	g.Expect(rec.CurrentPublication(ctx, string(ref0.UID), renewed.Revision)).To(BeFalse())
	g.Expect(rec.Withdraw(ctx, ref0, renewed.Revision)).To(Succeed())
	retained, err := rec.ReadOriginal(ctx, ref0)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(retained.Revision).To(BeEmpty())
	g.Expect(retained.Objects).To(Equal(h.Objects))
	g.Expect(retained.ExternalID).To(Equal(published.ExternalID))
	blocked = false
	_, err = rec.Reconcile(ctx, ref0)
	g.Expect(err).To(MatchError(ErrGrant))
	// A new authorization may resume until cancellation. Deleting the
	// request stops live authorization but keeps the original read window.
	login.Labels = map[string]string{revisionField: "3"}
	g.Expect(api.Update(ctx, login)).To(Succeed())
	resumed, err := rec.Reconcile(ctx, ref0)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(rec.CurrentPublication(ctx, string(ref0.UID), resumed.Revision)).To(BeTrue())
	g.Expect(api.Delete(ctx, obj)).To(Succeed())
	g.Expect(rec.CurrentPublication(ctx, string(ref0.UID), resumed.Revision)).To(BeFalse())
	retiring, err := mgr.Retiring(ctx, ref0)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(retiring.ClusterUID).To(Equal(resumed.ClusterUID))
	original, err := rec.ReadOriginal(ctx, ref0)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(original.Until.After(time.Now().Add(5 * time.Minute))).To(BeTrue())
	g.Expect(original.Revision).To(Equal(resumed.Revision))
	g.Expect(rec.Withdraw(ctx, ref0, resumed.Revision)).To(Succeed())
	grant, err := rec.Resolve(ctx, p, l)
	g.Expect(err).NotTo(HaveOccurred())
	testMerge(t, rec, project(p, l, grant))
	g.Expect(b.writes.Load()).To(BeZero())
	g.Expect(b.logins.Load()).To(Equal(b.logouts.Load()))
}

// Simulate the server committing a Secret update while the caller loses
// the response. The next reconciler must resume the same two objects.
type lostReply struct{ client.Writer }

func (w lostReply) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	if err := w.Writer.Update(ctx, obj, opts...); err != nil {
		return err
	}
	if s, ok := obj.(*core.Secret); ok && s.Name == SecretName {
		var records map[types.UID]History
		if json.Unmarshal(s.Data[ledgerKey], &records) != nil {
			return ErrLedger
		}
		for _, h := range records {
			if len(h.Objects) == 2 {
				return errors.New("reply lost")
			}
		}
	}
	return nil
}

func testMerge(t *testing.T, r Reconciler, entry reg.Projection) {
	t.Helper()
	g, ctx := NewWithT(t), t.Context()
	ready := make(chan struct{}, 2)
	release := make(chan struct{})
	done := make(chan error, 2)
	var attempts atomic.Int32
	for i := range 2 {
		go func() {
			row := entry
			row.ClusterName = fmt.Sprintf("owner-%d", i)
			row.ClusterUID = row.ClusterName + "-cluster"
			row.InfrastructureUID = row.ClusterName + "-infra"
			row.Evidence.RequestUID = row.ClusterName + "-request"
			row.Frontend.ID = row.ClusterName
			row.Frontend.Listener = row.ClusterName
			row.Reservation.ID = row.ClusterName
			row.Reservation.Host = fmt.Sprintf("10.20.0.%d", 11+i)
			row.Frontend.Reserved = row.Reservation.Host + "/32"
			row.Frontend.IPSAN = row.Reservation.Host
			ref := approval.Target{Key: client.ObjectKey{Name: row.ClusterName, Namespace: row.Namespace}, UID: types.UID(row.Evidence.RequestUID)}
			done <- r.update(ctx, ref, func(h *History, v *volume) error {
				if attempts.Add(1) <= 2 {
					ready <- struct{}{}
					<-release
				}
				*h = History{Target: ref, Original: d.Request{Namespace: row.Namespace, Name: row.ClusterName}, Objects: map[string]types.UID{}, Principal: "owner", PolicyUID: "policy", ClusterUID: types.UID(row.ClusterUID)}
				return v.replace(h, &row)
			}, ctx.Err)
		}()
	}
	for range 2 {
		select {
		case <-ready:
		case err := <-done:
			close(release)
			t.Fatalf("failed before conflict: %v", err)
		}
	}
	close(release)
	for range 2 {
		g.Expect(<-done).To(Succeed())
	}
	g.Expect(attempts.Load()).To(BeNumerically(">=", 3))
	v, err := r.load(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	var doc struct{ Grants []reg.Projection }
	g.Expect(json.Unmarshal(v.secret.Data[documentKey], &doc)).To(Succeed())
	g.Expect(doc.Grants).To(HaveLen(2))
	ref := v.records["owner-0-request"].Target
	err = r.update(ctx, ref, func(h *History, v *volume) error {
		h.Principal = strings.Repeat("x", core.MaxSecretSize)
		return nil
	}, ctx.Err)
	g.Expect(err).To(MatchError(ErrCapacity))
	current, err := r.load(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(current.secret.ResourceVersion).To(Equal(v.secret.ResourceVersion))
	g.Expect(current.secret.Data).To(Equal(v.secret.Data))
}

type publicationReads struct {
	client.Reader
	leases, publications int
	replace              bool
}

func (r *publicationReads) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if err := r.Reader.Get(ctx, key, obj, opts...); err != nil {
		return err
	}
	if key.Namespace != site {
		return nil
	}
	switch key.Name {
	case lease.LedgerName:
		r.leases++
	case SecretName:
		r.publications++
		if r.replace && r.publications == 2 {
			secret := obj.(*core.Secret)
			var rows map[types.UID]History
			if err := json.Unmarshal(secret.Data[ledgerKey], &rows); err != nil {
				return err
			}
			for _, row := range rows {
				for k := range row.Objects {
					row.Objects[k] = "other"
				}
			}
			raw, err := json.Marshal(rows)
			if err != nil {
				return err
			}
			secret.Data[ledgerKey] = raw
		}
	}
	return nil
}
