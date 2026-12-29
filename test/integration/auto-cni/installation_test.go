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

package autocni_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	apps "k8s.io/api/apps/v1"
	authorization "k8s.io/api/authorization/v1"
	coord "k8s.io/api/coordination/v1"
	core "k8s.io/api/core/v1"
	discovery "k8s.io/api/discovery/v1"
	rbac "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	authz "k8s.io/client-go/kubernetes/typed/authorization/v1"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	auto "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/cni"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	bundle "github.com/terraform-zstack-modules/cluster-api-provider-zstack/templates/addons/cni"
)

const templates = "../../../templates/addons/cni/"

type controls struct {
	stage          atomic.Int32
	writes, tokens atomic.Int32
	token          atomic.Value
	cancel         context.CancelFunc
}

const (
	normal int32 = iota
	dropGrant
	offline
	stopInstaller
	cutReply
	swapRole
	ageLease
	mutateGrant
)

// TLS separates the trusted preparer and installer. Only /version is
// substituted, since the envtest API runs a different patch release.
func proxy(t *testing.T, cfg *rest.Config, ctl *controls, api client.Client) *httptest.Server {
	t.Helper()
	g := NewWithT(t)
	upstream, err := url.Parse(cfg.Host)
	g.Expect(err).NotTo(HaveOccurred())
	preparer := httputil.NewSingleHostReverseProxy(upstream)
	preparer.Transport, err = rest.TransportFor(cfg)
	g.Expect(err).NotTo(HaveOccurred())
	installer := httputil.NewSingleHostReverseProxy(upstream)
	installer.Transport, err = rest.TransportFor(rest.AnonymousClientConfig(cfg))
	g.Expect(err).NotTo(HaveOccurred())
	cert, err := tls.X509KeyPair(cfg.CertData, cfg.KeyData)
	g.Expect(err).NotTo(HaveOccurred())
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ctl.stage.Load() == offline {
			w.WriteHeader(503)
			return
		}
		if r.URL.Path == "/version" {
			_, _ = io.WriteString(w, `{"gitVersion":"v1.37.4"}`)
			return
		}
		if r.Method != http.MethodGet {
			ctl.writes.Add(1)
		}
		if len(r.TLS.PeerCertificates) > 0 {
			if !bytes.Equal(cert.Certificate[0], r.TLS.PeerCertificates[0].Raw) || r.Header.Get("Authorization") != "" {
				w.WriteHeader(403)
				return
			}
			if strings.HasSuffix(r.URL.Path, "/token") {
				ctl.tokens.Add(1)
			}
			if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/leases/"+bundle.Account) &&
				ctl.stage.Load() == ageLease {
				var lease coord.Lease
				key := client.ObjectKey{Namespace: bundle.Namespace, Name: bundle.Account}
				if api.Get(r.Context(), key, &lease) == nil {
					// Simulate expiry without sleeping five minutes. UID, RV and
					// all reads/writes still come from the live API server.
					lease.CreationTimestamp = meta.NewTime(time.Now().Add(-time.Hour))
					_ = json.NewEncoder(w).Encode(lease)
					return
				}
			}
			if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/roles") &&
				ctl.stage.CompareAndSwap(mutateGrant, normal) {
				// Model an admission mutation. The returned UID is authoritative
				// even though the grant now fails the locked declaration check.
				var role rbac.Role
				if json.NewDecoder(r.Body).Decode(&role) != nil || len(role.Rules) == 0 {
					t.Error("role was not submitted")
					w.WriteHeader(400)
					return
				}
				role.Rules = role.Rules[:len(role.Rules)-1]
				raw, _ := json.Marshal(role)
				r.Body = io.NopCloser(bytes.NewReader(raw))
				r.ContentLength = int64(len(raw))
			}
			if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/serviceaccounts") &&
				ctl.stage.CompareAndSwap(dropGrant, normal) {
				preparer.ServeHTTP(httptest.NewRecorder(), r)
				w.WriteHeader(503)
				return
			}
			preparer.ServeHTTP(w, r)
			return
		}
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			w.WriteHeader(403)
			return
		}
		ctl.token.Store(r.Header.Get("Authorization"))
		if r.Method == http.MethodPost && !strings.HasSuffix(r.URL.Path, "reviews") {
			switch {
			case ctl.stage.CompareAndSwap(stopInstaller, normal):
				verifyScope(t, r, cfg)
				ctl.cancel()
				w.WriteHeader(503)
				return
			case ctl.stage.CompareAndSwap(cutReply, offline):
				installer.ServeHTTP(httptest.NewRecorder(), r)
				w.WriteHeader(503)
				return
			case ctl.stage.CompareAndSwap(swapRole, normal):
				var role rbac.ClusterRole
				key := client.ObjectKey{Name: bundle.Account}
				if api.Get(r.Context(), key, &role) != nil || api.Delete(r.Context(), &role) != nil {
					t.Error("cannot remove fixture role")
				}
				role.ObjectMeta = meta.ObjectMeta{Name: bundle.Account, Annotations: role.Annotations}
				if api.Create(r.Context(), &role) != nil {
					t.Error("cannot replace fixture role")
				}
				w.WriteHeader(503)
				return
			}
		}
		installer.ServeHTTP(w, r)
	}))
	s.TLS = &tls.Config{ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS12}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func verifyScope(t *testing.T, r *http.Request, cfg *rest.Config) {
	t.Helper()
	limited := rest.AnonymousClientConfig(cfg)
	limited.BearerToken = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	api, err := authz.NewForConfig(limited)
	if err != nil {
		t.Error("cannot prepare access review")
		return
	}
	const createVerb = "create"
	for _, attr := range []authorization.ResourceAttributes{
		{Verb: createVerb, Resource: "secrets", Namespace: bundle.Namespace},
		{Verb: createVerb, Resource: "serviceaccounts", Subresource: "token", Namespace: bundle.Namespace},
		{Verb: createVerb, Resource: "deployments", Namespace: "default", Group: "apps"},
		{Verb: createVerb, Resource: "clusterrolebindings", Group: rbac.GroupName},
		{Verb: "bind", Resource: "clusterroles", Group: rbac.GroupName},
		{Verb: "delete", Resource: "leases", Group: coord.GroupName, Namespace: bundle.Namespace},
	} {
		review := &authorization.SelfSubjectAccessReview{
			Spec: authorization.SelfSubjectAccessReviewSpec{ResourceAttributes: &attr},
		}
		answer, err := api.SelfSubjectAccessReviews().Create(r.Context(), review, meta.CreateOptions{})
		if err != nil || answer.Status.Allowed || answer.Status.EvaluationError != "" {
			t.Errorf("installer access isolation failed for %s", attr.Resource)
		}
	}
}

func TestAutomaticInstall(t *testing.T) {
	g, ctx := NewWithT(t), t.Context()
	env := &envtest.Environment{UseExistingCluster: new(false)}
	cfg, err := env.Start()
	g.Expect(err).NotTo(HaveOccurred())
	t.Cleanup(func() { g.Expect(env.Stop()).To(Succeed()) })
	cfg.QPS = -1
	api, err := client.New(cfg, client.Options{})
	g.Expect(err).NotTo(HaveOccurred())
	var ctl controls
	srv := proxy(t, cfg, &ctl, api)
	auth := auto.Authority{CA: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}),
		Certificate: cfg.CertData, Key: cfg.KeyData}
	var ns core.Namespace
	g.Eventually(func() error {
		return api.Get(ctx, client.ObjectKey{Name: bundle.Namespace}, &ns)
	}, 8*time.Second).Should(Succeed())
	lock, err := os.ReadFile("testdata/runtime-lock.json")
	g.Expect(err).NotTo(HaveOccurred())
	data, err := os.ReadFile(templates + "example.json")
	g.Expect(err).NotTo(HaveOccurred())
	plan := auto.Plan{ClusterUID: "workload-uid", CASHA256: fmt.Sprintf("sha256:%x", sha256.Sum256(auth.CA)),
		Management: delivery.ManagementTarget{Server: "https://192.0.2.1:6443", SystemUID: "management-uid",
			CASHA256: "sha256:" + strings.Repeat("c", 64)}}
	g.Expect(json.Unmarshal(data, &plan.Target)).To(Succeed())
	plan.Target.Server = srv.URL
	plan.Target.SystemUID = string(ns.UID)
	cm := &core.ConfigMap{ObjectMeta: meta.ObjectMeta{Namespace: bundle.Namespace, Name: "kubeadm-config"},
		Data: map[string]string{"ClusterConfiguration": `kubernetesVersion: v1.37.4
controlPlaneEndpoint: ` + strings.TrimPrefix(srv.URL, "https://") + `
networking:
  podSubnet: 10.32.0.0/16
  serviceSubnet: 10.96.0.0/16`}}
	g.Expect(api.Create(ctx, cm)).To(Succeed())
	temp, err := bundle.InstallerPermissions()
	g.Expect(err).NotTo(HaveOccurred())
	leaseKey := client.ObjectKey{Name: bundle.Account, Namespace: bundle.Namespace}
	clean := func() {
		t.Helper()
		for _, want := range temp {
			live := want.DeepCopy()
			g.Expect(apierrors.IsNotFound(api.Get(ctx, client.ObjectKeyFromObject(&want), live))).To(BeTrue(), want.GetKind())
		}
		g.Expect(apierrors.IsNotFound(api.Get(ctx, leaseKey, &coord.Lease{}))).To(BeTrue())
	}
	run := func() (auto.Result, error) { return plan.Reconcile(ctx, auth, lock) }
	for _, mutate := range []func(*auto.Plan){
		func(p *auto.Plan) { p.Target.SystemUID = "other" },
		func(p *auto.Plan) { p.Management.SystemUID = ns.UID },
		func(p *auto.Plan) { p.Management.Server = srv.URL },
		func(p *auto.Plan) { p.Management.CASHA256 = p.CASHA256 },
		func(p *auto.Plan) { p.CASHA256 = "invalid" },
		func(p *auto.Plan) { p.Target.MTU-- },
		func(p *auto.Plan) { p.Target.ServiceCIDR = "10.95.0.0/16" },
	} {
		bad := plan
		mutate(&bad)
		_, err = bad.Reconcile(ctx, auth, lock)
		g.Expect(err).To(HaveOccurred())
	}
	_, err = plan.Reconcile(ctx, auth, append(lock, ' '))
	g.Expect(err).To(MatchError(bundle.ErrMaterials))
	role := &rbac.ClusterRole{ObjectMeta: meta.ObjectMeta{Name: bundle.Account},
		Rules: []rbac.PolicyRule{{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}}}}
	g.Expect(api.Create(ctx, role)).To(Succeed())
	_, err = run()
	g.Expect(err).To(MatchError(bundle.ErrConflict))
	g.Expect(ctl.writes.Load()).To(BeZero())
	g.Expect(api.Delete(ctx, role)).To(Succeed())

	ctl.stage.Store(dropGrant)
	r, err := run()
	g.Expect(errors.Is(err, auto.ErrCleanup)).To(BeTrue(), "result=%+v, err=%v", r, err)
	g.Expect(r.RuntimeCreated).To(Equal(8))
	g.Expect(ctl.tokens.Load()).To(BeZero())
	var account core.ServiceAccount
	g.Expect(api.Get(ctx, leaseKey, &account)).To(Succeed())
	var lease coord.Lease
	g.Expect(api.Get(ctx, leaseKey, &lease)).To(Succeed())
	_, err = run()
	g.Expect(err).To(MatchError(auto.ErrBusy))
	g.Expect(plan.Revoke(ctx, auth, nil)).To(MatchError(auto.ErrCleanup))
	receipt := &auto.Receipt{LeaseUID: lease.UID, Kind: "ServiceAccount", UID: "unrelated"}
	g.Expect(plan.Revoke(ctx, auth, receipt)).To(MatchError(auto.ErrCleanup))
	receipt.UID = account.UID
	g.Expect(plan.Revoke(ctx, auth, receipt)).To(Succeed())
	clean()

	ctl.stage.Store(mutateGrant)
	_, err = run()
	g.Expect(err).To(MatchError(bundle.ErrConflict))
	g.Expect(ctl.tokens.Load()).To(BeZero())
	clean()

	interrupted, cancel := context.WithCancel(ctx)
	defer cancel()
	ctl.cancel = cancel
	ctl.stage.Store(stopInstaller)
	r, err = plan.Reconcile(interrupted, auth, lock)
	g.Expect(err).To(HaveOccurred())
	g.Expect(interrupted.Err()).To(MatchError(context.Canceled), "result=%+v, err=%v", r, err)
	clean()
	g.Expect(ctl.tokens.Load()).To(Equal(int32(1)))
	// A deleted SA can no longer authenticate the captured in-memory credential.
	g.Eventually(func() bool {
		_, err := bundle.Install(ctx, plan.Target, lock, auth.CA, strings.TrimPrefix(ctl.token.Load().(string), "Bearer "))
		return errors.Is(err, bundle.ErrPermission)
	}, 10*time.Second, time.Second).Should(BeTrue())

	ctl.stage.Store(swapRole)
	_, err = run()
	g.Expect(errors.Is(err, auto.ErrCleanup)).To(BeTrue(), "err=%v", err)
	g.Expect(plan.Revoke(ctx, auth, nil)).To(MatchError(auto.ErrCleanup))
	var replacement rbac.ClusterRole
	g.Expect(api.Get(ctx, client.ObjectKey{Name: bundle.Account}, &replacement)).To(Succeed())
	g.Expect(api.Delete(ctx, &replacement)).To(Succeed())
	g.Expect(plan.Revoke(ctx, auth, nil)).To(Succeed())
	clean()

	ctl.stage.Store(cutReply)
	r, err = run()
	g.Expect(errors.Is(err, auto.ErrCleanup)).To(BeTrue(), "err=%v", err)
	g.Expect(r.ObjectsCreated).To(BeZero())
	ctl.stage.Store(ageLease)
	r, err = run()
	ctl.stage.Store(normal)
	g.Expect(err).NotTo(HaveOccurred(), "result=%+v", r)
	g.Expect(r).To(Equal(auto.Result{Installed: true, ObjectsCreated: 29}))
	clean()
	count := ctl.writes.Load()
	r, err = run()
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(r).To(Equal(auto.Result{Installed: true}))
	g.Expect(ctl.writes.Load()).To(Equal(count))
	simulateRollout(t, api)
	r, err = run()
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(r).To(Equal(auto.Result{Installed: true, CalicoReady: true, DNSReady: true}))
	g.Expect(ctl.writes.Load()).To(Equal(count))
	var grant rbac.ClusterRole
	g.Expect(api.Get(ctx, client.ObjectKey{Name: "calico-node"}, &grant)).To(Succeed())
	grant.Rules = append(grant.Rules, role.Rules...)
	g.Expect(api.Update(ctx, &grant)).To(Succeed())
	_, err = run()
	g.Expect(err).To(MatchError(bundle.ErrConflict))
	g.Expect(ctl.writes.Load()).To(Equal(count))
	clean()
}

// envtest has neither a scheduler nor a kubelet. These are synthetic status
// updates to the real API, not evidence that pods or DNS ran in a guest.
func simulateRollout(t *testing.T, api client.Client) {
	const dnsLabel = "dns"
	t.Helper()
	g, ctx := NewWithT(t), t.Context()
	key := client.ObjectKey{Namespace: bundle.Namespace, Name: "calico-node"}
	var ds apps.DaemonSet
	g.Expect(api.Get(ctx, key, &ds)).To(Succeed())
	ds.Status = apps.DaemonSetStatus{ObservedGeneration: ds.Generation, CurrentNumberScheduled: 1,
		DesiredNumberScheduled: 1, UpdatedNumberScheduled: 1, NumberReady: 1, NumberAvailable: 1}
	g.Expect(api.Status().Update(ctx, &ds)).To(Succeed())
	key.Name = "calico-kube-controllers"
	var controllers apps.Deployment
	g.Expect(api.Get(ctx, key, &controllers)).To(Succeed())
	dns := &apps.Deployment{ObjectMeta: meta.ObjectMeta{Namespace: bundle.Namespace, Name: "coredns"},
		Spec: apps.DeploymentSpec{
			Replicas: new(int32(1)), Selector: &meta.LabelSelector{MatchLabels: map[string]string{"app": dnsLabel}},
			Template: core.PodTemplateSpec{
				ObjectMeta: meta.ObjectMeta{Labels: map[string]string{"app": dnsLabel}},
				Spec: core.PodSpec{Containers: []core.Container{{
					Name: dnsLabel, Image: "invalid.local/dns", ImagePullPolicy: core.PullNever}}}}}}
	g.Expect(api.Create(ctx, dns)).To(Succeed())
	for _, deployment := range []*apps.Deployment{&controllers, dns} {
		want := *deployment.Spec.Replicas
		deployment.Status = apps.DeploymentStatus{ObservedGeneration: deployment.Generation, Replicas: want,
			UpdatedReplicas: want, ReadyReplicas: want, AvailableReplicas: want}
		g.Expect(api.Status().Update(ctx, deployment)).To(Succeed())
	}
	service := &core.Service{ObjectMeta: meta.ObjectMeta{Name: "kube-dns", Namespace: bundle.Namespace},
		Spec: core.ServiceSpec{Ports: []core.ServicePort{{Port: 53, Protocol: core.ProtocolUDP}}}}
	g.Expect(api.Create(ctx, service)).To(Succeed())
	slice := &discovery.EndpointSlice{
		ObjectMeta: meta.ObjectMeta{Name: "dns-test", Namespace: bundle.Namespace,
			Labels: map[string]string{discovery.LabelServiceName: "kube-dns"},
			OwnerReferences: []meta.OwnerReference{{APIVersion: "v1", Kind: "Service",
				Name: service.Name, UID: service.UID, Controller: new(true)}}},
		AddressType: discovery.AddressTypeIPv4,
		Endpoints: []discovery.Endpoint{{Addresses: []string{"10.32.0.12"},
			Conditions: discovery.EndpointConditions{Ready: new(true)}}}}
	g.Expect(api.Create(ctx, slice)).To(Succeed())
}
