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

package machine_test

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"maps"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/controller"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func managementAPI(t *testing.T) client.Client {
	t.Helper()
	scheme := runtime.NewScheme()
	must(t, core.AddToScheme(scheme))
	must(t, capi.AddToScheme(scheme))
	must(t, infra.AddToScheme(scheme))
	cmd := exec.CommandContext(t.Context(), "go", "list", "-m", "-f", "{{.Dir}}", "sigs.k8s.io/cluster-api")
	module, err := cmd.Output()
	must(t, err)
	root := strings.TrimSpace(string(module))
	dirs := filepath.Join(root, "core", "config", "crd", "bases")
	env := &envtest.Environment{UseExistingCluster: new(false), ErrorIfCRDPathMissing: true,
		CRDDirectoryPaths: []string{
			filepath.Join("..", "..", "..", "config", "crd", "bases"),
			filepath.Join(dirs, "cluster.x-k8s.io_clusters.yaml"),
			filepath.Join(dirs, "cluster.x-k8s.io_machines.yaml"),
			filepath.Join(root, "bootstrap/kubeadm/config/crd/bases/bootstrap.cluster.x-k8s.io_kubeadmconfigs.yaml"),
		}}
	cfg, err := env.Start()
	if err != nil {
		t.Fatal("cannot start local envtest control plane")
	}
	t.Cleanup(func() { must(t, env.Stop()) })
	api, err := client.New(cfg, client.Options{Scheme: scheme})
	must(t, err)
	return api
}

type lab struct {
	t          *testing.T
	api        client.Client
	projects   map[string]*backend
	pool       *identity.Pool
	reconciler *controller.ZStackMachineReconciler
}

func (l *lab) authorize(_ context.Context, r identity.Request) (identity.Registration, error) {
	b := l.projects[r.Namespace]
	if b == nil || r.Platform != b.reg.Scope.Platform || r.Project != b.reg.Scope.Project ||
		r.ConnectionSecret != b.reg.Credential || r.NetworkID != networkID {
		return identity.Registration{}, identity.ErrAccessDenied
	}
	return b.reg, nil
}

func (l *lab) restart() {
	if l.pool != nil {
		must(l.t, l.pool.Close(l.t.Context()))
	}
	pool, err := identity.NewPool(l.api, l.authorize, l.open, 10*time.Second)
	must(l.t, err)
	l.pool = pool
	l.reconciler = &controller.ZStackMachineReconciler{
		Client: l.api, APIReader: l.api, Authorize: l.authorize, Sessions: pool,
		Nodes: func(_ context.Context, owner *capi.Cluster, _ *infra.ZStackCluster) ([]core.Node, error) {
			if n := l.projects[owner.Namespace].node; n != nil {
				return []core.Node{*n}, nil
			}
			return nil, nil
		},
		CheckMachine: func(ctx context.Context, owner *capi.Cluster, z *infra.ZStackCluster,
			m *capi.Machine, i *infra.ZStackMachine) (context.Context, error) {
			b := l.projects[i.Namespace]
			if b == nil || z.Spec.Project != b.reg.Scope.Project || m.Spec.ClusterName != owner.Name ||
				client.ObjectKeyFromObject(i) != b.key {
				return nil, identity.ErrAccessDenied
			}
			return ctx, nil
		},
		AuthorizeRetirement: func(_ context.Context, b c.Binding) c.Decision {
			if p := l.projects[b.Scope.Namespace]; p != nil && p.op.Binding == b && p.reg.Scope == b.Scope {
				return c.Allowed
			}
			return c.Denied
		},
	}
}

const (
	clusterName = "lab"
	worker      = "worker"
	login       = "connection"
	bootstrap   = "bootstrap"
	hold        = "test.example.org/observe"
)

type machine struct {
	*backend
	lab    *lab
	secret *core.Secret
}

func newLab(t *testing.T, api client.Client, first, second c.Platform) (*machine, *machine) {
	t.Helper()
	l := &lab{t: t, api: api, projects: map[string]*backend{}}
	l.restart()
	t.Cleanup(func() { must(t, l.pool.Close(context.Background())) })
	a := l.install(first)
	b := l.install(second)
	for site, peer := range map[*machine]*machine{a: b, b: a} {
		// Same UUID in the other account is a real collision in the backing inventory.
		foreign := peer.op.Binding
		foreign.VMUUID = site.op.Binding.VMUUID
		peer.resources[foreign.VMUUID] = c.RecycleTarget{Binding: foreign, State: c.Present, RootVolumeUUID: "keep"}
	}
	return a, b
}

func (l *lab) install(platform c.Platform) *machine {
	t, ctx := l.t, l.t.Context()
	ns := &core.Namespace{ObjectMeta: metav1.ObjectMeta{GenerateName: "conformance-"}}
	must(t, l.api.Create(ctx, ns))
	meta := func(name string) metav1.ObjectMeta { return metav1.ObjectMeta{Namespace: ns.Name, Name: name} }
	scope := c.Scope{Platform: platform, Namespace: ns.Name, ConnectionID: ns.Name + "-connection",
		Project: ns.Name + "-project"}
	srv := httptest.NewTLSServer(nil)
	t.Cleanup(srv.Close)
	cred := &core.Secret{ObjectMeta: meta(login)}
	ca := &core.Secret{ObjectMeta: meta("ca"), Data: map[string][]byte{
		"ca.crt": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}),
	}}
	b := &backend{t: t, api: l.api, key: client.ObjectKey{Namespace: ns.Name, Name: worker},
		generation: "initial", resources: map[string]c.RecycleTarget{},
		reg: identity.Registration{Scope: scope, Tenant: "tenant", Endpoint: srv.URL, VersionVerified: true,
			Credential: client.ObjectKeyFromObject(cred), CA: client.ObjectKeyFromObject(ca)}}
	l.projects[ns.Name] = b
	cred.Data = map[string][]byte{"credentials": []byte(b.credential())}
	must(t, l.api.Create(ctx, ca))
	must(t, l.api.Create(ctx, cred))
	owner := &capi.Cluster{ObjectMeta: meta(clusterName)}
	owner.Spec.InfrastructureRef = capi.ContractVersionedObjectReference{
		APIGroup: infra.GroupVersion.Group, Kind: "ZStackCluster", Name: clusterName}
	owner.Spec.ControlPlaneEndpoint = capi.APIEndpoint{Host: "192.0.2.10", Port: 6443}
	must(t, l.api.Create(ctx, owner))
	z := &infra.ZStackCluster{ObjectMeta: meta(clusterName), Spec: infra.ZStackClusterSpec{
		Platform: infra.Platform(platform), EndpointPolicy: infra.EndpointExternal,
		ConnectionSecret: login, NetworkID: networkID, Project: scope.Project,
	}}
	z.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(owner, capi.GroupVersion.WithKind("Cluster"))}
	must(t, l.api.Create(ctx, z))
	r := controller.ZStackClusterReconciler{Client: l.api, APIReader: l.api, Observer: cluster.Observer{
		Authorize: l.authorize, Sessions: l.pool,
		External: func(_ context.Context, k network.Key, ep capi.APIEndpoint) (string, c.Decision) {
			if k.Scope != scope || k.ClusterUID != string(owner.UID) || ep != owner.Spec.ControlPlaneEndpoint {
				return "", c.Denied
			}
			return "external-pinned", c.Allowed
		},
	}}
	_, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(z)})
	must(t, err)
	m := &machine{backend: b, lab: l}
	m.prepare()
	return m
}

func (m *machine) prepare() {
	ctx := m.t.Context()
	meta := metav1.ObjectMeta{Name: worker, Namespace: m.key.Namespace, Finalizers: []string{hold}}
	owner := &capi.Machine{ObjectMeta: meta}
	owner.Spec.ClusterName = clusterName
	owner.Labels = map[string]string{capi.ClusterNameLabel: clusterName}
	owner.Spec.InfrastructureRef = capi.ContractVersionedObjectReference{
		APIGroup: infra.GroupVersion.Group, Kind: "ZStackMachine", Name: worker}
	const group = "bootstrap.cluster.x-k8s.io"
	owner.Spec.Bootstrap = capi.Bootstrap{DataSecretName: new(bootstrap), ConfigRef: capi.ContractVersionedObjectReference{
		APIGroup: group, Kind: "KubeadmConfig", Name: bootstrap}}
	must(m.t, m.api.Create(ctx, owner))
	ref := *metav1.NewControllerRef(owner, capi.GroupVersion.WithKind("Machine"))
	obj := &infra.ZStackMachine{ObjectMeta: meta}
	obj.OwnerReferences = []metav1.OwnerReference{ref}
	obj.Spec.MachineParameters = infra.MachineParameters{
		NetworkID: networkID, ImageID: imageID, OfferingID: "small", RootDiskGiB: 32}
	must(m.t, m.api.Create(ctx, obj))
	cfg := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": group + "/v1beta2", "kind": "KubeadmConfig", "spec": map[string]any{"format": "cloud-config"}}}
	cfg.SetNamespace(m.key.Namespace)
	cfg.SetName(bootstrap)
	cfg.SetOwnerReferences([]metav1.OwnerReference{ref})
	cfg.SetLabels(owner.Labels)
	must(m.t, m.api.Create(ctx, cfg))
	cfg.Object["status"] = map[string]any{"dataSecretName": bootstrap,
		"initialization": map[string]any{"dataSecretCreated": true}}
	must(m.t, m.api.Status().Update(ctx, cfg))
	m.secret = &core.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: m.key.Namespace, Name: bootstrap,
		Labels:          owner.Labels,
		OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(cfg, cfg.GroupVersionKind())}},
		Type: capi.ClusterSecretType, Data: map[string][]byte{"value": []byte("probe-" + string(owner.UID))}}
	// The real controller allocates IDs and seals Prepared before a Secret exists.
	record := readCreate(m.t, m.step())
	m.op = record.Intent.Operation
	if record.State != vm.Prepared || m.op.Check(m.reg.Scope, c.Create) != c.NoFailure ||
		m.op.Binding.MachineUID != string(owner.UID) || m.counts.creates != 0 {
		m.t.Fatal("invalid prepared intent")
	}
}

func readCreate(t *testing.T, obj *infra.ZStackMachine) vm.CreateRecord {
	t.Helper()
	var record vm.CreateRecord
	must(t, json.Unmarshal([]byte(obj.Annotations[infra.CreateJournalAnnotation]), &record))
	return record
}

func (m *machine) current() *infra.ZStackMachine {
	obj := new(infra.ZStackMachine)
	must(m.t, m.api.Get(m.t.Context(), m.key, obj))
	return obj
}

func (m *machine) step() *infra.ZStackMachine {
	m.t.Helper()
	type snapshot struct {
		counts    ledger
		inventory map[string]c.RecycleTarget
	}
	before := map[*backend]snapshot{}
	for _, peer := range m.lab.projects {
		if peer != m.backend {
			before[peer] = snapshot{peer.counts, maps.Clone(peer.resources)}
		}
	}
	_, err := m.lab.reconciler.Reconcile(m.t.Context(), ctrl.Request{NamespacedName: m.key})
	must(m.t, err)
	for peer, saved := range before {
		if peer.counts != saved.counts || !maps.Equal(peer.resources, saved.inventory) {
			m.t.Fatal("another project received a request or its inventory changed")
		}
	}
	return m.current()
}
