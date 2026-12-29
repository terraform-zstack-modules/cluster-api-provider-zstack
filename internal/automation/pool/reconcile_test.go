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

package pool

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	auth "k8s.io/api/authentication/v1"
	core "k8s.io/api/core/v1"
	rbac "k8s.io/api/rbac/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/rest"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/registration"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	d "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type fault struct {
	http.RoundTripper
	writes, reads atomic.Int32
	before, after atomic.Bool
}

func (f *fault) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/machines") {
		f.reads.Add(1)
	}
	if r.Method != http.MethodPut || !strings.HasSuffix(r.URL.Path, "/scale") {
		return f.RoundTripper.RoundTrip(r)
	}
	f.writes.Add(1)
	if f.before.Swap(false) {
		return nil, context.DeadlineExceeded
	}
	resp, err := f.RoundTripper.RoundTrip(r)
	if err == nil && f.after.Swap(false) {
		_ = resp.Body.Close()
		return nil, context.DeadlineExceeded
	}
	return resp, err
}

type lab struct {
	run
	admin    client.Client
	cfg      *rest.Config
	md       *capi.MachineDeployment
	set      *capi.MachineSet
	fault    *fault
	machines []*capi.Machine
	released []int32
	disk     c.InstanceState
}

func api(t *testing.T, cfg *rest.Config) client.Client {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{core.AddToScheme, auth.AddToScheme, rbac.AddToScheme, infra.AddToScheme, capi.AddToScheme} {
		must(t, add(scheme))
	}
	cl, err := client.New(cfg, client.Options{Scheme: scheme})
	must(t, err)
	return cl
}

func setup(t *testing.T) (client.Client, *rest.Config, ledger) {
	t.Helper()
	dir, err := exec.CommandContext(t.Context(), "go", "list", "-m", "-f", "{{.Dir}}", "sigs.k8s.io/cluster-api").Output()
	must(t, err)
	paths := make([]string, 1, 5)
	paths[0] = "../../../config/crd/bases"
	for _, name := range []string{"clusters", "machinedeployments", "machinesets", "machines"} {
		paths = append(paths, filepath.Join(strings.TrimSpace(string(dir)), "core/config/crd/bases", "cluster.x-k8s.io_"+name+".yaml"))
	}
	env := &envtest.Environment{UseExistingCluster: new(false), ErrorIfCRDPathMissing: true, CRDDirectoryPaths: paths}
	cfg, err := env.Start()
	must(t, err)
	t.Cleanup(func() { must(t, env.Stop()) })
	admin := api(t, cfg)
	cm := &core.ConfigMap{ObjectMeta: meta.ObjectMeta{Name: LedgerName, Namespace: "kube-system"}}
	must(t, admin.Create(t.Context(), cm))
	return admin, cfg, ledger{admin, admin, cm.Namespace, cm.UID}
}

func (f *lab) actorClient(t *testing.T) {
	ctx := t.Context()
	b, err := os.ReadFile("../../../test/delivery/resize/rbac.yaml")
	must(t, err)
	dec := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(bytes.ReplaceAll(b, []byte("team-a"), []byte(f.md.Namespace))), 4096)
	sa := &core.ServiceAccount{}
	for _, o := range []client.Object{sa, &rbac.Role{}, &rbac.RoleBinding{}, &rbac.ClusterRole{}, &rbac.ClusterRoleBinding{}} {
		must(t, dec.Decode(o))
		must(t, f.admin.Create(ctx, o))
	}
	token := &auth.TokenRequest{}
	must(t, f.admin.SubResource("token").Create(ctx, sa, token))
	cfg := rest.AnonymousClientConfig(f.cfg)
	cfg.BearerToken = token.Status.Token
	cfg.Wrap(func(rt http.RoundTripper) http.RoundTripper { f.fault = &fault{RoundTripper: rt}; return f.fault })
	f.actor = api(t, cfg)
	f.grant.Principal = "system:serviceaccount:" + sa.Namespace + ":" + sa.Name
	f.grant.PrincipalUID = string(sa.UID)
	must(t, wait.PollUntilContextTimeout(ctx, 50*time.Millisecond, 10*time.Second, true, func(ctx context.Context) (bool, error) {
		_, err := d.ReadPool(ctx, f.actor, f.grant)
		return err == nil, nil
	}))
}

const demo = "demo"

func newLab(t *testing.T, admin client.Client, cfg *rest.Config, j ledger, ns string) *lab {
	t.Helper()
	ctx := t.Context()
	must(t, admin.Create(ctx, &core.Namespace{ObjectMeta: meta.ObjectMeta{Name: ns}}))
	const prefix = "infrastructure.cluster.x-k8s.io/delivery-"
	parent := &capi.Cluster{ObjectMeta: meta.ObjectMeta{Namespace: ns, Name: demo, Annotations: map[string]string{prefix + "request": "approved"}}}
	parent.Spec.InfrastructureRef = capi.ContractVersionedObjectReference{APIGroup: infra.GroupVersion.Group, Kind: "ZStackCluster", Name: demo}
	must(t, admin.Create(ctx, parent))
	owned := func(name string) meta.ObjectMeta {
		return meta.ObjectMeta{Name: name, Namespace: ns, Annotations: map[string]string{prefix + "request": "approved", prefix + "cluster": string(parent.UID)}, OwnerReferences: []meta.OwnerReference{*meta.NewControllerRef(parent, capi.GroupVersion.WithKind("Cluster"))}}
	}
	z := &infra.ZStackCluster{ObjectMeta: owned(demo), Spec: infra.ZStackClusterSpec{Platform: infra.PlatformCloud, Project: "project", NetworkID: strings.Repeat("a", 32), ConnectionSecret: "connection", EndpointPolicy: infra.EndpointManaged}}
	must(t, admin.Create(ctx, z))
	md := &capi.MachineDeployment{ObjectMeta: owned(demo + "-workers")}
	md.Spec.ClusterName, md.Spec.Replicas = demo, new(int32(2))
	md.Spec.Selector.MatchLabels = map[string]string{capi.MachineDeploymentNameLabel: md.Name}
	md.Spec.Template.Labels = md.Spec.Selector.MatchLabels
	spec := &md.Spec.Template.Spec
	spec.ClusterName, spec.Version = demo, "v1.37.0"
	spec.InfrastructureRef = capi.ContractVersionedObjectReference{APIGroup: infra.GroupVersion.Group, Kind: "ZStackMachineTemplate", Name: "template"}
	spec.Bootstrap.ConfigRef = capi.ContractVersionedObjectReference{APIGroup: "bootstrap.cluster.x-k8s.io", Kind: "KubeadmConfigTemplate", Name: "join"}
	must(t, admin.Create(ctx, md))
	set := &capi.MachineSet{ObjectMeta: meta.ObjectMeta{Name: "workers", Namespace: ns, OwnerReferences: []meta.OwnerReference{*meta.NewControllerRef(md, capi.GroupVersion.WithKind("MachineDeployment"))}}}
	set.Spec.ClusterName, set.Spec.Template, set.Spec.Selector = demo, md.Spec.Template, md.Spec.Selector
	must(t, admin.Create(ctx, set))
	f := &lab{admin: admin, cfg: cfg, md: md, set: set}
	f.ledger = j
	f.grant = d.ResizeGrant{Namespace: ns, Name: demo, ClusterUID: parent.UID, InfrastructureUID: z.UID, PoolUID: md.UID, WorkerCapacity: 3, ValidUntil: time.Now().Add(time.Hour)}
	f.owner = Subject{Target: approval.Target{Key: client.ObjectKeyFromObject(parent), UID: types.UID(ns + "-req")}, ClusterUID: parent.UID, InfrastructureUID: z.UID, PoolUID: md.UID}
	f.check = func(context.Context) bool { return true }
	f.confirm = func(context.Context) error { f.released = append(f.released, f.want); return nil }
	f.inspect = f.inventoryFor
	f.generation, f.want, f.initial = 2, 3, 2
	f.add(t, "first")
	f.add(t, "second")
	f.status(t, 2)
	f.actorClient(t)
	return f
}

func (f *lab) add(t *testing.T, name string) {
	m := &capi.Machine{ObjectMeta: meta.ObjectMeta{Name: name, Namespace: f.md.Namespace, OwnerReferences: []meta.OwnerReference{*meta.NewControllerRef(f.set, capi.GroupVersion.WithKind("MachineSet"))}, Finalizers: []string{"testing.example/drain"}}, Spec: f.set.Spec.Template.Spec}
	m.Spec.InfrastructureRef.Kind, m.Spec.InfrastructureRef.Name = "ZStackMachine", name
	m.Spec.Bootstrap.ConfigRef.Kind, m.Spec.Bootstrap.ConfigRef.Name = "KubeadmConfig", name
	must(t, f.admin.Create(t.Context(), m))
	f.machines = append(f.machines, m)
}

func (f *lab) status(t *testing.T, n int32) {
	must(t, f.admin.Get(t.Context(), client.ObjectKeyFromObject(f.md), f.md))
	f.md.Status.ReadyReplicas, f.md.Status.Replicas, f.md.Status.ObservedGeneration = &n, &n, f.md.Generation
	must(t, f.admin.Status().Update(t.Context(), f.md))
}

func (f *lab) inventoryFor(_ context.Context, q Query, original []Member) (Inventory, error) {
	o := Inventory{Query: q, ObservedAt: time.Now()}
	live := map[types.UID]bool{}
	for _, m := range f.machines {
		live[m.UID] = true
		o.Active = append(o.Active, Member{m.UID, "vm-" + string(m.UID), "root-" + string(m.UID)})
	}
	for _, m := range original {
		if !live[m.MachineUID] {
			o.Retired = append(o.Retired, Released{m, true, c.InRecycleBin, f.disk})
		}
	}
	return o, nil
}

func (f *lab) step(t *testing.T, expected error) Result {
	t.Helper()
	op := f.run
	got, err := op.reconcile(t.Context())
	if !errors.Is(err, expected) {
		t.Fatalf("wanted %v got %v, status %#v", expected, err, got)
	}
	return got
}

func (f *lab) drain(t *testing.T, supersede bool) {
	t.Helper()
	ctx := t.Context()
	f.add(t, "third")
	f.status(t, 3)
	if f.step(t, nil).Pool.Phase != converged {
		t.Fatal("growth not confirmed")
	}
	f.step(t, nil)
	if f.fault.writes.Load() != 1 {
		t.Fatal("growth replayed")
	}
	f.generation, f.want, f.grant.WorkerCapacity = 3, 1, 1
	prev := f.check
	f.check = func(context.Context) bool {
		f.check = prev
		f.md.Annotations["example.test/concurrent"] = "updated"
		must(t, f.admin.Update(ctx, f.md))
		return true
	}
	f.step(t, ErrConflict)
	f.step(t, nil)
	m := f.machines[1]
	must(t, f.admin.Delete(ctx, m))
	must(t, f.admin.Get(ctx, client.ObjectKeyFromObject(m), m))
	m.Status.Conditions = []meta.Condition{{Type: capi.MachineDeletingCondition, Status: meta.ConditionTrue, Reason: capi.MachineDeletingDrainingNodeReason, ObservedGeneration: m.Generation, LastTransitionTime: meta.Now(), Message: "cannot evict pod as it would violate the pod's disruption budget."}}
	must(t, f.admin.Status().Update(ctx, m))
	blocked := f.step(t, nil)
	if blocked.Pool.Phase != "DrainBlocked" || len(blocked.Pool.Deleting) != 1 || blocked.Pool.Deleting[0].MachineUID != m.UID || blocked.Pool.Deleting[0].Action == "" || len(f.released) != 0 {
		t.Fatalf("drain %#v", blocked)
	}
	if supersede {
		f.generation, f.want, f.grant.WorkerCapacity = 4, 2, 2
	}
	for _, old := range f.machines[1:] {
		if old.DeletionTimestamp == nil {
			must(t, f.admin.Delete(ctx, old))
		}
		must(t, f.admin.Get(ctx, client.ObjectKeyFromObject(old), old))
		old.Finalizers = nil
		must(t, f.admin.Update(ctx, old))
	}
	f.machines = f.machines[:1]
	f.status(t, 1)
	f.step(t, ErrEvidence)
	if len(f.released) > 0 {
		t.Fatal("missing disk evidence accepted")
	}
	f.disk = c.InRecycleBin
	if supersede {
		f.step(t, ErrConflict)
		if len(f.released) > 0 {
			t.Fatal("old generation released capacity")
		}
		f.step(t, nil)
		f.add(t, "fourth")
		f.status(t, 2)
	}
	final := f.step(t, nil)
	f.step(t, nil)
	if !final.Settled || final.Degraded == supersede || !final.ProbeRequired || len(f.released) != 1 || f.released[0] != f.want || final.Pool.Phase != converged {
		t.Fatalf("final %#v releases %v", final, f.released)
	}
}

func TestManagedResize(t *testing.T) {
	a, cfg, j := setup(t)
	x := newLab(t, a, cfg, j, "tenant-a")
	y := newLab(t, a, cfg, j, "tenant-b")
	x.fault.after.Store(true)
	y.fault.before.Store(true)
	result := make(chan error, 2)
	for _, f := range []*lab{x, y} {
		go func() { _, err := f.reconcile(t.Context()); result <- err }()
	}
	for range 2 {
		if err := <-result; !errors.Is(err, ErrUnknown) && !errors.Is(err, ErrJournal) {
			t.Fatal(err)
		}
	}
	for _, f := range []*lab{x, y} {
		if f.fault.writes.Load() == 0 {
			f.step(t, ErrUnknown)
		}
		f.fault.reads.Store(0)
	}
	x.step(t, nil)
	y.step(t, ErrUnknown)
	for _, f := range []*lab{x, y} {
		if f.fault.reads.Load() != 2 || f.fault.writes.Load() != 1 {
			t.Fatalf("reads %d writes %d", f.fault.reads.Load(), f.fault.writes.Load())
		}
	}
	x.drain(t, false)
	y.step(t, ErrUnknown)
	if y.fault.writes.Load() != 1 {
		t.Fatal("ambiguous write repeated")
	}
	z := newLab(t, a, cfg, j, "tenant-c")
	z.step(t, nil)
	z.drain(t, true)
}

func TestReceiptAndMemberFences(t *testing.T) {
	p := &approval.Plan{Generation: 1, Target: approval.Target{Key: client.ObjectKey{Namespace: "team-a", Name: demo}, UID: "request"}}
	p.Request.Workers.Replicas = 3
	p.Approvals.WorkerCapacity = 3
	p.Approvals.Principal = "owner"
	p.Approvals.ValidUntil = time.Now().Add(time.Hour)
	const poolKey = "MachineDeployment/demo-workers"
	h := reg.History{Target: p.Target, Principal: p.Approvals.Principal, ClusterUID: "cluster", InfrastructureUID: "infra", Revision: "revision", Until: time.Now().Add(time.Minute),
		Objects: map[string]types.UID{"Cluster/demo": "cluster", "ZStackCluster/demo": "infra", poolKey: "pool"}}
	h.Original.Workers.Replicas = 2
	r := Reconciler{Principal: "system:serviceaccount:team-a:resizer", PrincipalUID: "pinned-sa"}
	op, err := r.authorize(p, h)
	must(t, err)
	if op.grant.PoolUID != "pool" || op.grant.Principal != r.Principal || op.grant.ValidUntil != h.Until {
		t.Fatal("grant not pinned to protected actor and receipt")
	}
	p.Approvals.WorkerCapacity = 2
	if _, err = r.authorize(p, h); !errors.Is(err, ErrDenied) {
		t.Fatal("unreserved capacity")
	}
	p.Approvals.WorkerCapacity = 3
	delete(h.Objects, poolKey)
	if _, err = r.authorize(p, h); !errors.Is(err, ErrDenied) {
		t.Fatal("missing pool UID")
	}
	m := []Member{{"a", "a-vm", "a-root"}, {"b", "b-vm", "b-root"}}
	evidence := Inventory{Active: m[:1], Retired: []Released{{m[1], true, c.InRecycleBin, c.ConfirmedRemoved}}}
	if !evidence.accounts(m) {
		t.Fatal("verified reclaim refused")
	}
	evidence.Retired[0].MachineGone = false
	if evidence.accounts(m) {
		t.Fatal("original machine still present")
	}
	evidence.Retired[0].MachineGone = true
	evidence.Retired[0].VM = c.NotVisible
	if evidence.accounts(m) {
		t.Fatal("negative VM read accepted")
	}
	evidence.Retired[0].VM = c.ConfirmedRemoved
	evidence.Retired[0].RootVolumeUUID = "other"
	if evidence.accounts(m) {
		t.Fatal("foreign disk proved retirement")
	}
	evidence.Retired[0].Member = m[1]
	evidence.Active = []Member{{"foreign", "x", "y"}}
	if evidence.accounts(m) {
		t.Fatal("same count but foreign worker")
	}
}
