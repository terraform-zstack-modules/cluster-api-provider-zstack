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

// Command report is an independent, read-only management observer. It runs
// inside the protected site and never returns a kubeconfig or a private key.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	auth "k8s.io/api/authentication/v1"
	core "k8s.io/api/core/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	kcp "sigs.k8s.io/cluster-api/api/controlplane/kubeadm/v1beta2"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"
	strict "sigs.k8s.io/json"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	flow "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator"
	rt "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/runtime"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/workload"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/unattended/site"
)

var errUnavailable = errors.New("ReportUnavailable")

type pins struct{ Namespace, BrokerName, BrokerUID, SiteName, SiteUID, ForeignName, ForeignUID string }
type source struct {
	client.Client
	broker client.Reader
	key    client.ObjectKey
}

func (s source) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if key.Namespace == s.key.Namespace {
		switch obj.(type) {
		case *core.Secret:
			if key.Name != s.key.Name+"-kubeconfig" {
				return errUnavailable
			}
			return s.broker.Get(ctx, key, obj, opts...)
		case *kcp.KubeadmControlPlane:
			if key.Name != s.key.Name+"-cp" {
				return errUnavailable
			}
			return s.broker.Get(ctx, key, obj, opts...)
		}
	}
	return s.Client.Get(ctx, key, obj, opts...)
}

func parse(raw []byte, v any) bool {
	extra, e := strict.UnmarshalStrict(raw, v)
	return e == nil && len(extra) == 0
}

func connect(ctx context.Context, dir string, t delivery.ManagementTarget, role, name, uid, ns string) (client.Client, error) {
	if uid == "" || ns == "" || name != "system:serviceaccount:"+ns+":capz-"+role {
		return nil, errUnavailable
	}
	token := "site.token"
	if role == "access-broker" {
		token = "broker.token"
	}
	c, e := t.Connect(ctx, filepath.Join(dir, "management.ca"), filepath.Join(dir, token))
	var who auth.SelfSubjectReview
	if e != nil || c.Create(ctx, &who) != nil || who.Status.UserInfo.Username != name || who.Status.UserInfo.UID != uid {
		return nil, errUnavailable
	}
	return c, nil
}

type observer struct {
	m      site.Milestone
	config flow.Config
	api    source
	ns     string
}

func load(ctx context.Context, dir string, m site.Milestone) (observer, error) {
	var p pins
	var s flow.Config
	for file, dst := range map[string]any{"reader.json": &p, "site.json": &s} {
		raw, e := os.ReadFile(filepath.Join(dir, file))
		if e != nil || !parse(raw, dst) {
			return observer{}, errUnavailable
		}
	}
	if p.SiteUID == p.BrokerUID || p.Namespace == m.Key.Namespace || s.ProbeJournal == "" || s.ProbeJournal == m.Key.Namespace {
		return observer{}, errUnavailable
	}
	a, e := connect(ctx, dir, s.Management, "site-reader", p.SiteName, p.SiteUID, p.Namespace)
	if e != nil {
		return observer{}, e
	}
	b, e := connect(ctx, dir, s.Management, "access-broker", p.BrokerName, p.BrokerUID, p.Namespace)
	if e != nil {
		return observer{}, e
	}
	return observer{m, s, source{a, b, m.Key}, p.Namespace}, nil
}

func matches(o *infra.ZStackClusterRequest, m site.Milestone, early bool) bool {
	if m.Deleted || m.Request == "" || m.Generation < 1 || m.Workers < 1 || m.Key.Name == "" || m.Key.Namespace == "" ||
		client.ObjectKeyFromObject(o) != m.Key || o.UID != m.Request || o.DeletionTimestamp != nil || o.ResourceVersion == "" ||
		o.Generation != m.Generation || o.Spec.WorkerReplicas != m.Workers {
		return false
	}
	s := o.Status
	if early {
		return true
	}
	if m.Cluster == "" || m.Infrastructure == "" || s.ClusterUID != m.Cluster || s.InfrastructureUID != m.Infrastructure || s.ObservedGeneration != m.Generation {
		return false
	}
	if m.Workers == 1 {
		return s.Phase == "Degraded" && s.Reason == "SingleWorker"
	}
	return s.Phase == "Ready" && s.Reason == "Delivered"
}

func (o observer) history(ctx context.Context, early bool) (reg.History, error) {
	var obj infra.ZStackClusterRequest
	m := o.m
	if o.api.Get(ctx, m.Key, &obj) != nil || !matches(&obj, m, early) {
		return reg.History{}, errUnavailable
	}
	user, e := webhook.ReadRequestOwner(&obj)
	if e != nil || user != o.config.Owner {
		return reg.History{}, errUnavailable
	}
	rec := reg.Reconciler{Resolver: approval.Resolver{SystemNamespace: o.ns, Reader: o.api}, SecretUID: o.config.RegistrationUID}
	h, e := rec.ReadOriginal(ctx, approval.Target{Key: m.Key, UID: m.Request})
	if e != nil || h.Revision == "" || h.Principal != user.Principal || h.PrincipalUID != user.PrincipalUID || h.Binding != o.config.Binding ||
		h.ClusterUID == "" || h.InfrastructureUID == "" || h.Frontend.Port != 6443 || h.Frontend.Host == "" ||
		m.Cluster != "" && string(h.ClusterUID) != m.Cluster || m.Infrastructure != "" && string(h.InfrastructureUID) != m.Infrastructure {
		return reg.History{}, errUnavailable
	}
	return h, nil
}

func (o observer) pin(ctx context.Context, h reg.History) (workload.AccessPin, error) {
	var p workload.AccessPin
	var cm core.ConfigMap
	key := client.ObjectKey{Namespace: o.config.ProbeJournal, Name: fmt.Sprintf("workload-%x", sha256.Sum256([]byte(o.m.Request)))}
	if o.api.Get(ctx, key, &cm) != nil || cm.UID == "" || cm.DeletionTimestamp != nil || cm.Immutable == nil || !*cm.Immutable ||
		len(cm.Data) != 3 || len(cm.BinaryData) != 0 || cm.Data["cluster"] != string(h.ClusterUID) || cm.Data["infra"] != string(h.InfrastructureUID) ||
		!parse([]byte(cm.Data["identity"]), &p) || p.ManagementUID != o.config.Management.SystemUID || p.SystemUID == "" || p.ManagementUID == p.SystemUID || p.SecretUID == "" ||
		p.KCPUID == "" || p.KCPUID != h.Objects["KubeadmControlPlane/"+o.m.Key.Name+"-cp"] || !publicCA(p.CA) {
		return workload.AccessPin{}, errUnavailable
	}
	return p, nil
}

func publicCA(raw []byte) bool {
	b, trailing := pem.Decode(raw)
	if b == nil || len(b.Headers) != 0 || b.Type != "CERTIFICATE" || len(trailing) > 0 || !bytes.Equal(pem.EncodeToMemory(b), raw) {
		return false
	}
	cert, e := x509.ParseCertificate(b.Bytes)
	return e == nil && cert.IsCA
}

type endpoint struct{ Server, CASHA256, CA string }
type result struct {
	View                        cluster.WorkloadReport
	Server, CASHA256, SystemUID string
}

func (o observer) read(ctx context.Context, dir, mode string) (value any, err error) {
	early := mode != ""
	h, e := o.history(ctx, early)
	if e != nil {
		return nil, e
	}
	var sec core.Secret
	if o.api.Get(ctx, client.ObjectKey{Namespace: o.ns, Name: reg.SecretName}, &sec) != nil || sec.UID != o.config.RegistrationUID || sec.DeletionTimestamp != nil {
		return nil, errUnavailable
	}
	data := sec.Data["registration.json"]
	defer clear(data)
	if len(data) == 0 {
		return nil, errUnavailable
	}
	tmp, e := os.MkdirTemp("/dev/shm", "capz-read-")
	if e != nil {
		return nil, errUnavailable
	}
	defer func() {
		if os.RemoveAll(tmp) != nil {
			value, err = nil, errUnavailable
		}
	}()
	path := filepath.Join(tmp, "registration.json")
	if os.WriteFile(path, data, 0400) != nil {
		return nil, errUnavailable
	}
	control, e := rt.Open(o.api, registration.Store{Reader: o.api, Path: path}, o.ns, dir)
	if e != nil {
		return nil, errUnavailable
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if control.Sessions.Close(cleanup) != nil {
			value, err = nil, errUnavailable
		}
	}()
	current := func() bool { return control.Store.CurrentPublication(ctx, string(o.m.Request), h.Revision) }
	if !current() {
		return nil, errUnavailable
	}
	if mode == "registration" {
		return struct {
			Request, Cluster, Infrastructure, Revision string
			ObservedAt                                 time.Time
		}{string(o.m.Request), string(h.ClusterUID), string(h.InfrastructureUID), h.Revision, time.Now().UTC()}, nil
	}
	p, e := o.pin(ctx, h)
	if e != nil {
		return nil, e
	}
	server := "https://" + h.Frontend.Host + ":6443"
	sum := fmt.Sprintf("sha256:%x", sha256.Sum256(p.CA))
	var out any = endpoint{server, sum, string(p.CA)}
	if mode == "cni" || mode == inventoryMode {
		out, e = o.observeWorkload(ctx, h, p, control.Store, server, mode)
		if e != nil {
			return nil, errUnavailable
		}
	}
	if !early {
		v, e := delivery.ManagedReport(ctx, control.Store, control.Sessions, delivery.ViewGrant{Namespace: o.m.Key.Namespace, Name: o.m.Key.Name, ClusterUID: h.ClusterUID, InfrastructureUID: h.InfrastructureUID})
		if e != nil || !v.CanProbe() || v.Workers != int(o.m.Workers) || v.ClusterUID != h.ClusterUID {
			return nil, errUnavailable
		}
		out = result{v, server, sum, string(p.SystemUID)}
	}
	latest, e := o.history(ctx, early)
	if e != nil || latest.Revision != h.Revision || latest.ClusterUID != h.ClusterUID || latest.InfrastructureUID != h.InfrastructureUID || !current() {
		return nil, errUnavailable
	}
	return out, nil
}

func run(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	if len(args) < 1 || len(args) > 2 || len(args) == 2 && args[1] != "target" && args[1] != "registration" && args[1] != "cni" && args[1] != inventoryMode || !filepath.IsAbs(args[0]) {
		return errUnavailable
	}
	st, e := os.Lstat(args[0])
	if e != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return errUnavailable
	}
	raw, e := io.ReadAll(io.LimitReader(in, 4097))
	var m site.Milestone
	if e != nil || len(raw) > 4096 || !parse(raw, &m) || m.Request == "" || m.Key.Name == "" || m.Key.Namespace == "" || m.Deleted {
		return errUnavailable
	}
	o, e := load(ctx, args[0], m)
	if e != nil {
		return errUnavailable
	}
	mode := ""
	if len(args) == 2 {
		mode = args[1]
	}
	v, e := o.read(ctx, args[0], mode)
	if e != nil {
		return errUnavailable
	}
	return json.NewEncoder(out).Encode(v)
}

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	err := run(ctx, os.Args[1:], os.Stdin, os.Stdout)
	cancel()
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, errUnavailable)
		os.Exit(1)
	}
}

// Observe only the original workload. Use the server's
// creation timestamp, never infer installation from a later Ready milestone.
func (o observer) observeWorkload(ctx context.Context, h reg.History, p workload.AccessPin, store registration.Store, server, mode string) (any, error) {
	var c capi.Cluster
	var z infra.ZStackCluster
	if o.api.Get(ctx, o.m.Key, &c) != nil || o.api.Get(ctx, o.m.Key, &z) != nil || c.UID != h.ClusterUID || z.UID != h.InfrastructureUID {
		return nil, errUnavailable
	}
	reader := workload.Reader{Management: o.api, Authorize: func(ctx context.Context, c *capi.Cluster, z *infra.ZStackCluster) error {
		_, e := store.CheckCluster(ctx, c, z)
		return e
	}}
	var d appsv1.DaemonSet
	var inv inventory
	err := reader.Deliver(ctx, &c, &z, p, func(raw []byte) error {
		cfg, e := clientcmd.RESTConfigFromKubeConfig(raw)
		if e != nil || cfg.Host != server {
			return errUnavailable
		}
		cfg.Proxy = func(*http.Request) (*url.URL, error) { return nil, nil }
		cl, e := rest.HTTPClientFor(cfg)
		if e != nil {
			return errUnavailable
		}
		defer cl.CloseIdleConnections()
		cl.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		if mode == inventoryMode {
			var err error
			inv, err = inventoryFor(ctx, cl, server, int(o.m.Workers)+1)
			return err
		}
		return getJSON(ctx, cl, server+"/apis/apps/v1/namespaces/kube-system/daemonsets/calico-node", &d)
	})
	if err == nil && mode == inventoryMode {
		inv.Request, inv.Cluster, inv.Infrastructure, inv.SystemUID = string(o.m.Request), string(c.UID), string(z.UID), string(p.SystemUID)
		inv.ObservedAt = time.Now().UTC()
		return inv, nil
	}
	if err != nil || d.Name != "calico-node" || d.Namespace != systemNamespace || d.UID == "" || d.Kind != "DaemonSet" || d.APIVersion != "apps/v1" || d.DeletionTimestamp != nil || d.CreationTimestamp.IsZero() {
		return nil, errUnavailable
	}
	return struct {
		Request, Cluster, Infrastructure, UID string
		CreatedAt, ObservedAt                 time.Time
	}{string(o.m.Request), string(c.UID), string(z.UID), string(d.UID), d.CreationTimestamp.UTC(), time.Now().UTC()}, nil
}
