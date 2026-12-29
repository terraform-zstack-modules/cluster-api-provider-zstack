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

package approval

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	d "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
)

const (
	site      = "operator"
	account   = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	user      = "ffffffffffffffffffffffffffffffff"
	networkID = "11111111111111111111111111111111"
	imageID   = "22222222222222222222222222222222"
	sessionID = "55555555555555555555555555555555"
	rangeJSON = `{"uuid":"66666666666666666666666666666666","l3NetworkUuid":"11111111111111111111111111111111","networkCidr":"10.20.0.0/24","startIp":"10.20.0.100","endIp":"10.20.0.200","gateway":"10.20.0.1","ipVersion":4}`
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

func TestOnlineQuota(t *testing.T) {
	g := NewWithT(t)
	scheme := runtime.NewScheme()
	g.Expect(core.AddToScheme(scheme)).To(Succeed())
	g.Expect(infra.AddToScheme(scheme)).To(Succeed())
	env := envtest.Environment{UseExistingCluster: new(false), CRDDirectoryPaths: []string{"../../../config/crd/bases"}, ErrorIfCRDPathMissing: true}
	cfg, err := env.Start()
	g.Expect(err).NotTo(HaveOccurred())
	t.Cleanup(func() { g.Expect(env.Stop()).To(Succeed()) })
	newAPI := func() client.Client {
		api, err := client.New(cfg, client.Options{Scheme: scheme})
		g.Expect(err).NotTo(HaveOccurred())
		return api
	}
	api := newAPI()
	ctx := t.Context()
	for _, namespace := range []string{site, "team-a", "team-b"} {
		g.Expect(api.Create(ctx, &core.Namespace{ObjectMeta: meta.ObjectMeta{Name: namespace}})).To(Succeed())
	}
	budget := Budget{Project: "project-a", Nodes: 3, ValidUntil: time.Now().Add(time.Hour)}
	cm := &core.ConfigMap{ObjectMeta: meta.ObjectMeta{Name: LedgerName, Namespace: site}, Data: map[string]string{"ledger.json": encoded(t, ledger{Budgets: map[string]Budget{"cloud/" + account: budget, "zsvirt/" + account: budget}, Holds: map[types.UID]hold{}})}}
	g.Expect(api.Create(ctx, cm)).To(Succeed())
	for _, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
		t.Run(string(platform), func(t *testing.T) {
			first, second := newAPI(), newAPI()
			testPlatform(t, first, second, platform)
		})
	}
}

func encoded(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func testPlatform(t *testing.T, api, other client.Client, platform c.Platform) {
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
	var profiles [2]*core.ConfigMap
	var policies [2]*infra.ZStackResourcePolicy
	var targets [2]Target
	for i, ns := range []string{"team-a", "team-b"} {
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
		log := LogReport{Platform: platform, ConnectionID: string(id.UID), Project: p.Spec.Project, Account: account, NetworkID: networkID, Server: b.version, SDK: sdk, Access: "Gateway", ImageID: imageID, ImageDigest: a.Artifact.BuildOutput.FileDigest,
			PlatformImageDigest: "sha256:" + strings.Repeat("1", 64), ConfigurationDigest: "sha256:" + strings.Repeat("2", 64), ScannedAt: time.Now().Add(-time.Minute), ValidUntil: expiry, NoSensitiveOutput: true}
		profile := Profile{PolicyGeneration: p.Generation, UserUUID: sub, TemplateDigest: a.TemplateDigest, ConfigurationDigest: log.ConfigurationDigest, PlatformImageDigest: log.PlatformImageDigest,
			ValidUntil: expiry, LogDigest: fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(encoded(t, log)))), ControlPlane: a.ControlPlane, Workers: a.Workers, NodeCIDR: "10.20.0.0/24", PodCIDR: "10.32.0.0/16", ServiceCIDR: "10.96.0.0/16",
			Network: a.Network, Artifact: a.Artifact, Catalog: a.Catalog, Inventory: a.Inventory}
		cm := &core.ConfigMap{ObjectMeta: meta.ObjectMeta{Namespace: site, Name: "capz-profile-" + string(p.UID)}, Data: map[string]string{"profile.json": encoded(t, profile), "log.json": encoded(t, log)}}
		create(cm)
		owner := webhook.RequestOwner{Principal: ns, ConnectionID: string(id.UID), PolicyUID: string(p.UID)}
		obj := &infra.ZStackClusterRequest{ObjectMeta: meta.ObjectMeta{Name: "demo-" + string(platform), Namespace: ns, Annotations: map[string]string{infra.RequestOwnerAnnotation: encoded(t, owner)}, Finalizers: []string{infra.RequestFinalizer}}, Spec: infra.ZStackClusterRequestSpec{IdentityRef: id.Name, PolicyRef: p.Name, KubernetesVersion: p.Spec.KubernetesVersion, ControlPlaneReplicas: 1, WorkerReplicas: 2}}
		create(obj)
		requests[i], profiles[i], policies[i] = obj, cm, p
		targets[i] = Target{Key: client.ObjectKeyFromObject(obj), UID: obj.UID}
	}
	resolvers := [2]Resolver{{Reader: api, Writer: api, SystemNamespace: site}, {Reader: other, Writer: other, SystemNamespace: site}}
	r := resolvers[0]
	for _, fault := range []string{"interrupted", "image", "account", "partial", "range"} {
		b.fault.Store(fault)
		_, err := r.Prepare(ctx, targets[0])
		g.Expect(err).To(MatchError(ErrCatalog), fault)
	}
	b.fault.Store("")
	cm := profiles[0]
	saved := cm.Data["profile.json"]
	var profile Profile
	g.Expect(decode(saved, &profile)).To(BeTrue())
	profile.ValidUntil = time.Now().Add(-time.Minute)
	cm.Data["profile.json"] = encoded(t, profile)
	g.Expect(api.Update(ctx, cm)).To(Succeed())
	_, err := r.Prepare(ctx, targets[0])
	g.Expect(err).To(MatchError(ErrExpired))
	cm.Data["profile.json"] = saved
	g.Expect(api.Update(ctx, cm)).To(Succeed())

	logRaw := cm.Data["log.json"]
	var report LogReport
	g.Expect(decode(logRaw, &report)).To(BeTrue())
	g.Expect(decode(saved, &profile)).To(BeTrue())
	for _, bad := range []string{"expired", "project", "unsafe"} {
		modified := report
		want := ErrEvidence
		switch bad {
		case "expired":
			modified.ValidUntil = time.Now().Add(-time.Minute)
			want = ErrExpired
		case "project":
			modified.Project = "project-b"
		case "unsafe":
			modified.NoSensitiveOutput = false
		}
		cm.Data["log.json"] = encoded(t, modified)
		profile.LogDigest = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(cm.Data["log.json"])))
		cm.Data["profile.json"] = encoded(t, profile)
		g.Expect(api.Update(ctx, cm)).To(Succeed())
		_, err = r.Prepare(ctx, targets[0])
		g.Expect(err).To(MatchError(want))
	}
	cm.Data["log.json"] = logRaw
	cm.Data["profile.json"] = saved
	g.Expect(api.Update(ctx, cm)).To(Succeed())
	budgetKey := string(platform) + "/" + account
	setBudget := func(until time.Time) {
		var ledgerMap core.ConfigMap
		var l ledger
		g.Expect(api.Get(ctx, client.ObjectKey{Namespace: site, Name: LedgerName}, &ledgerMap)).To(Succeed())
		g.Expect(decode(ledgerMap.Data["ledger.json"], &l)).To(BeTrue())
		budget := l.Budgets[budgetKey]
		budget.ValidUntil = until
		l.Budgets[budgetKey] = budget
		ledgerMap.Data["ledger.json"] = encoded(t, l)
		g.Expect(api.Update(ctx, &ledgerMap)).To(Succeed())
	}
	setBudget(time.Now().Add(-time.Minute))
	_, err = r.Prepare(ctx, targets[0])
	g.Expect(err).To(MatchError(ErrExpired))
	setBudget(expiry)
	var results [2]error
	done := make(chan int, 2)
	for i := range targets {
		go func() { _, results[i] = resolvers[i].Prepare(ctx, targets[i]); done <- i }()
	}
	<-done
	<-done
	winner := 0
	if errors.Is(results[0], ErrQuota) {
		winner = 1
	}
	loser := 1 - winner
	g.Expect(results[winner]).NotTo(HaveOccurred())
	g.Expect(results[loser]).To(MatchError(ErrQuota))
	ep := d.EndpointApproval{ID: "lease", Host: "10.20.0.10", Mode: "ExternalTCP", Reserved: "10.20.0.10/32", Exclusive: true, RouteVerified: true, SANVerified: true, PassThrough: true, Available: true}
	// Reopen through the other client to verify durable idempotence.
	prior, err := resolvers[loser].Prepare(ctx, targets[winner])
	g.Expect(err).NotTo(HaveOccurred())
	plan, err := resolvers[loser].ForSubmission(ctx, prior, ep)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(plan.Approvals.Principal).To(Equal(targets[winner].Key.Namespace))
	g.Expect(plan.Approvals.WorkerCapacity).To(Equal(int32(2)))
	_, err = d.Preflight(ctx, plan.Request, plan.Approvals)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(r.Release(ctx, targets[winner])).To(MatchError(ErrChanged))
	g.Expect(api.Delete(ctx, requests[loser])).To(Succeed())
	g.Expect(r.Release(ctx, targets[loser])).To(Succeed())
	g.Expect(checkHeld(ctx, api, targets[winner])).To(Equal(int32(3)))
	// Intent alone cannot return capacity. Lose the response to a successful
	// generation change, then resume via the other management client.
	obj := requests[winner]
	obj.Spec.WorkerReplicas = 1
	g.Expect(api.Update(ctx, obj)).To(Succeed())
	lost := r
	lost.Writer = lostResponse{Writer: api}
	_, err = lost.Prepare(ctx, targets[winner])
	g.Expect(err).To(MatchError(ErrLedger))
	fresh := Resolver{Reader: other, Writer: other, SystemNamespace: site}
	_, err = r.ForSubmission(ctx, prior, ep)
	g.Expect(err).To(MatchError(ErrChanged))
	prior, err = fresh.Prepare(ctx, targets[winner])
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(checkHeld(ctx, api, targets[winner])).To(Equal(int32(3)))
	g.Expect(r.ConfirmShrink(ctx, targets[winner], obj.Generation-1, 1)).To(MatchError(ErrChanged))
	g.Expect(r.ConfirmShrink(ctx, targets[winner], obj.Generation, 1)).To(Succeed())
	g.Expect(checkHeld(ctx, api, targets[winner])).To(Equal(int32(2)))

	policies[winner].Spec.Enabled = false
	g.Expect(api.Update(ctx, policies[winner])).To(Succeed())
	_, err = r.ForSubmission(ctx, prior, ep)
	g.Expect(err).To(MatchError(ErrChanged))
	g.Expect(api.Delete(ctx, requests[winner])).To(Succeed())
	g.Expect(r.Release(ctx, targets[winner])).To(Succeed())
	g.Expect(r.Release(ctx, targets[winner])).To(Succeed())
	g.Expect(checkHeld(ctx, api, targets[winner])).To(BeZero())
	g.Expect(b.writes.Load()).To(BeZero())
	g.Expect(b.logins.Load()).To(Equal(b.logouts.Load()))
}

func checkHeld(ctx context.Context, api client.Client, target Target) int32 {
	var cm core.ConfigMap
	var l ledger
	if api.Get(ctx, client.ObjectKey{Namespace: site, Name: LedgerName}, &cm) != nil || !decode(cm.Data["ledger.json"], &l) {
		return -1
	}
	return l.Holds[target.UID].Nodes
}

type lostResponse struct{ client.Writer }

func (w lostResponse) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	if err := w.Writer.Update(ctx, obj, opts...); err != nil {
		return err
	}
	return context.DeadlineExceeded
}
