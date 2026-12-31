//go:build liveprobe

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

package autoprobe_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/cni"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/readiness"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/readiness/probe"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/workload"
)

// Only for a disposable offline cluster with synthetic management identities.
func TestLiveProbe(t *testing.T) {
	dir := os.Getenv("CAPZ_PROBE_DIR")
	if info,
		err := os.Lstat(dir); err != nil || !info.IsDir() || !filepath.IsAbs(dir) || info.Mode().Perm() != 0700 {
		t.Fatal("private directory")
	}
	read := func(name string) []byte {
		p := filepath.Join(dir, name)
		info, err := os.Lstat(p)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 1<<20 {
			t.Fatal("private input")
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal("missing input")
		}
		return raw
	}
	raw := read("plan.json")
	var approval struct {
		Plan         cni.Plan
		ValidUntil   time.Time
		ClientSHA256 string
	}
	if os.Getenv("CAPZ_PROBE_APPROVED") != sum(raw) || json.Unmarshal(raw, &approval) != nil ||
		time.Until(approval.ValidUntil) < 6*time.Minute {
		t.Fatal("unapproved")
	}
	a := cni.Authority{CA: read("ca.pem"), Certificate: read("client.pem"), Key: read("client.key")}
	defer clear(a.Key)
	p := approval.Plan
	if sum(a.CA) != p.CASHA256 || sum(a.Certificate) != approval.ClientSHA256 {
		t.Fatal("input mismatch")
	}
	target := probe.Target{Server: p.Target.Server, CASHA256: fmt.Sprintf("%x",
		sha256.Sum256(a.CA)), Version: "v1.37.4",
		ClusterUID: p.ClusterUID, SystemUID: types.UID(p.Target.SystemUID)}
	m := readiness.Monitor{API: fake.NewClientBuilder().Build(), Namespace: management, Target: target,
		Management: p.Management, MaxAge: time.Minute, Observe: observe(t, target, a)}
	ctx := t.Context()
	s, err := m.Reconcile(ctx, a)
	t.Logf("probe %+v", s)
	if err != nil || !s.BusinessReady || !s.CleanupConfirmed {
		t.Fatal("three paths", err)
	}
	if again, err := m.Query(ctx); err != nil || s != again {
		t.Fatal("readback")
	}
	material := cni.Authority{CA: a.CA, Certificate: read("reader.pem"), Key: read("reader.key")}
	defer clear(material.Key)
	service, req := fixture(t, target, p.Management, material)
	exerciseReader(t, target, service, req)
}
func exerciseReader(t *testing.T, target probe.Target, service readiness.Access, req delivery.AccessRequest) {
	ctx := t.Context()
	var buf bytes.Buffer
	if service.Download(ctx, req, &buf) != nil {
		t.Fatal("download denied")
	}
	defer clear(buf.Bytes())
	cfg, err := clientcmd.RESTConfigFromKubeConfig(buf.Bytes())
	if err != nil || cfg.BearerToken == "" || len(cfg.KeyData) > 0 || len(cfg.CertData) > 0 || cfg.Host != target.Server {
		t.Fatal("unexpected delivery")
	}
	cfg.Proxy = noProxy
	reader, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		t.Fatal("reader")
	}
	if nodes, err := reader.CoreV1().Nodes().List(ctx, metav1.ListOptions{}); err != nil || len(nodes.Items) != 3 {
		t.Fatal("nodes")
	}
	if _, err := reader.CoreV1().Secrets("default").List(ctx, metav1.ListOptions{}); !apierrors.IsForbidden(err) {
		t.Fatal("reader was not restricted")
	}
	req.Project = "another"
	var denied bytes.Buffer
	if service.Download(ctx, req, &denied) == nil || denied.Len() != 0 {
		t.Fatal("foreign output")
	}
	t.Log("limited node access succeeded, secrets forbidden and foreign project denied without output")
}

func noProxy(*http.Request) (*url.URL, error) { return nil, nil }

func observe(t *testing.T, target probe.Target, a cni.Authority) func(context.Context) (cluster.WorkloadReport, error) {
	cfg := &rest.Config{Host: target.Server, Proxy: noProxy, Timeout: 10 * time.Second,
		TLSClientConfig: rest.TLSClientConfig{CAData: a.CA, KeyData: a.Key, CertData: a.Certificate}}
	httpClient, err := rest.HTTPClientFor(cfg)
	if err != nil {
		t.Fatal("http")
	}
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	api, err := kubernetes.NewForConfigAndClient(cfg, httpClient)
	if err != nil {
		t.Fatal("client")
	}
	return func(ctx context.Context) (cluster.WorkloadReport, error) {
		snap, err := workload.ReadNetwork(ctx, httpClient, target.Server)
		if err != nil {
			t.Fatal("network")
		}
		nodes, err := api.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
		if err != nil || len(nodes.Items) != 3 {
			t.Fatal("nodes")
		}
		r := cluster.WorkloadReport{Workers: 2, Version: target.Version, ObservedAt: time.Now(),
			ClusterUID: target.ClusterUID,
			CNIReady:   snap.Calico.Ready && snap.Controllers.Ready,
			DNSReady:   snap.DNS.Ready && snap.DNSPublished}
		for _, n := range nodes.Items {
			_, cp := n.Labels["node-role.kubernetes.io/control-plane"]
			m := cluster.MemberStatus{MachineName: n.Name, MachineUID: types.UID("fixture-" + n.Name),
				NodeName: n.Name,
				NodeUID:  n.UID, ProviderID: n.Spec.ProviderID, ControlPlane: cp, WorkerEligible: !cp,
				VMRunning: true, NodeRefVerified: true}
			for _, c := range n.Status.Conditions {
				if c.Type == core.NodeReady {
					m.NodeReady = c.Status == core.ConditionTrue
				}
			}
			r.Members = append(r.Members, m)
		}
		return r, nil
	}
}
