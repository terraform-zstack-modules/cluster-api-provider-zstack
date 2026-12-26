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

package network_test

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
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
	auth "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	rbac "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/templates/addons/cni"
)

const root = "../../../templates/addons/cni/"

func example(t *testing.T) (cni.Target, []byte) {
	t.Helper()
	g := NewWithT(t)
	data, err := os.ReadFile(root + "example.json")
	g.Expect(err).NotTo(HaveOccurred())
	var target cni.Target
	g.Expect(json.Unmarshal(data, &target)).To(Succeed())
	lock, err := os.ReadFile(root + "lock.json")
	g.Expect(err).NotTo(HaveOccurred())
	return target, lock
}

func installFixture(t *testing.T, cfg *rest.Config) (string, string) {
	t.Helper()
	g, ctx := NewWithT(t), t.Context()
	api, err := client.New(cfg, client.Options{})
	g.Expect(err).NotTo(HaveOccurred())
	var ns corev1.Namespace
	g.Eventually(func() error {
		return api.Get(ctx, client.ObjectKey{Name: cni.Namespace}, &ns)
	}, 10*time.Second).Should(Succeed())
	data, err := os.ReadFile(root + "installer-rbac.yaml")
	g.Expect(err).NotTo(HaveOccurred())
	decoder := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(data), 4096)
	for {
		var obj unstructured.Unstructured
		err = decoder.Decode(&obj)
		if errors.Is(err, io.EOF) {
			break
		}
		g.Expect(err).NotTo(HaveOccurred())
		if obj.GetKind() == "Role" {
			// Start without permission for the last object, to exercise the full read barrier.
			rules, _, _ := unstructured.NestedSlice(obj.Object, "rules")
			for _, rule := range rules {
				fields := rule.(map[string]any)
				if fields["resources"].([]any)[0] == "daemonsets" && fields["verbs"].([]any)[0] == "create" {
					fields["resources"] = []any{"daemonsets"}
				}
			}
			g.Expect(unstructured.SetNestedSlice(obj.Object, rules, "rules")).To(Succeed())
		}
		g.Expect(api.Create(ctx, &obj)).To(Succeed())
	}
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "kubeadm-config", Namespace: cni.Namespace},
		Data: map[string]string{"ClusterConfiguration": `kubernetesVersion: v1.37.4
networking:
  podSubnet: 10.32.0.0/16
  serviceSubnet: 10.96.0.0/16`},
	}
	g.Expect(api.Create(ctx, cm)).To(Succeed())
	cs, err := kubernetes.NewForConfig(cfg)
	g.Expect(err).NotTo(HaveOccurred())
	sa := cs.CoreV1().ServiceAccounts(cni.Namespace)
	token, err := sa.CreateToken(ctx, cni.Account, &auth.TokenRequest{}, metav1.CreateOptions{})
	g.Expect(err).NotTo(HaveOccurred())
	return string(ns.UID), token.Status.Token
}

func TestInstall(t *testing.T) {
	g := NewWithT(t)
	env := &envtest.Environment{UseExistingCluster: new(false)}
	cfg, err := env.Start()
	g.Expect(err).NotTo(HaveOccurred())
	t.Cleanup(func() { g.Expect(env.Stop()).To(Succeed()) })
	target, lock := example(t)
	uid, token := installFixture(t, cfg)
	target.SystemUID = uid

	// envtest is 1.37.0. Only version discovery simulates the pinned patch.
	// The proxy never receives admin credentials. Every object, authorization
	// and authentication call uses the installer token against the real API.
	upstream, err := url.Parse(cfg.Host)
	g.Expect(err).NotTo(HaveOccurred())
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	proxy.Transport, err = rest.TransportFor(rest.AnonymousClientConfig(cfg))
	g.Expect(err).NotTo(HaveOccurred())
	var writes, stop atomic.Int32
	var versionMismatch atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/version" {
			if versionMismatch.Load() {
				_, _ = io.WriteString(w, `{"gitVersion":"v1.37.0"}`)
				return
			}
			_, _ = io.WriteString(w, `{"gitVersion":"v1.37.4"}`)
			return
		}
		if r.Method == http.MethodPost && !strings.HasSuffix(r.URL.Path, "reviews") {
			if writes.Load() == stop.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			writes.Add(1)
		}
		proxy.ServeHTTP(w, r)
	}))
	defer srv.Close()
	target.Server = srv.URL
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	install := func() (int, error) { return cni.Install(t.Context(), target, lock, ca, token) }
	versionMismatch.Store(true)
	_, err = install()
	g.Expect(err).To(MatchError(cni.ErrIdentity))
	versionMismatch.Store(false)
	target.SystemUID = "unrelated"
	_, err = install()
	g.Expect(err).To(MatchError(cni.ErrIdentity))
	target.SystemUID = uid
	g.Expect(writes.Load()).To(BeZero())
	_, err = install()
	g.Expect(errors.Is(err, cni.ErrGrants)).To(BeTrue())
	g.Expect(writes.Load()).To(BeZero())
	api, err := client.New(cfg, client.Options{})
	g.Expect(err).NotTo(HaveOccurred())
	objects, err := cni.Render(target, lock)
	g.Expect(err).NotTo(HaveOccurred())
	grants := cni.Grants(objects)
	g.Expect(grants).To(HaveLen(8))
	for _, obj := range grants {
		g.Expect(api.Create(t.Context(), &obj)).To(Succeed())
	}
	_, err = install()
	g.Expect(errors.Is(err, cni.ErrPermission)).To(BeTrue())
	g.Expect(writes.Load()).To(BeZero())
	var role rbac.Role
	g.Expect(api.Get(t.Context(), client.ObjectKey{Namespace: cni.Namespace, Name: cni.Account}, &role)).To(Succeed())
	role.Rules = append(role.Rules, rbac.PolicyRule{
		APIGroups: []string{"apps"}, Resources: []string{"deployments"}, Verbs: []string{"create"},
	})
	g.Expect(api.Update(t.Context(), &role)).To(Succeed())
	target.ServiceCIDR = "10.95.0.0/16"
	_, err = install()
	g.Expect(err).To(MatchError(cni.ErrNetwork))
	target.ServiceCIDR = "10.96.0.0/16"
	stop.Store(8)
	n, err := install()
	g.Expect(err).To(MatchError(cni.ErrAPI))

	g.Expect(n).To(Equal(8))
	stop.Store(-1)
	n, err = install()
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(n).To(Equal(22))
	n, err = install()
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(n).To(BeZero())
	g.Expect(writes.Load()).To(Equal(int32(30)))
	// The last object conflicts while an earlier one is missing.
	var cm corev1.ConfigMap
	g.Expect(api.Get(t.Context(), client.ObjectKey{Namespace: cni.Namespace, Name: "calico-config"}, &cm)).To(Succeed())
	g.Expect(api.Delete(t.Context(), &cm)).To(Succeed())
	last := objects[len(objects)-1]
	g.Expect(api.Get(t.Context(), client.ObjectKeyFromObject(&last), &last)).To(Succeed())
	last.SetAnnotations(nil)
	g.Expect(api.Update(t.Context(), &last)).To(Succeed())
	n, err = install()
	g.Expect(errors.Is(err, cni.ErrConflict)).To(BeTrue())
	g.Expect(n).To(BeZero())
	g.Expect(writes.Load()).To(Equal(int32(30)))
	srv.Close()
	_, err = install()
	g.Expect(err).To(MatchError(cni.ErrAPI))
}
