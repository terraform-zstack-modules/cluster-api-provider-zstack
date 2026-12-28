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

package delivery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	auth "k8s.io/api/authentication/v1"
	core "k8s.io/api/core/v1"
	policy "k8s.io/api/policy/v1"
	rbac "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/rest"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
)

type scaleFixture struct {
	admin, operator client.Client
	grant           ResizeGrant
	pool, other     *capi.MachineDeployment
	set             *capi.MachineSet
}

func resizeFixture(t *testing.T) *scaleFixture {
	t.Helper()
	path, err := exec.CommandContext(t.Context(), "go", "list", "-m", "-f", "{{.Dir}}", "sigs.k8s.io/cluster-api").Output()
	mustAccess(t, err)
	resources := []string{"clusters", "machinedeployments", "machinesets", "machines"}
	paths := make([]string, 1, len(resources)+1)
	paths[0] = filepath.Join("..", "..", "config", "crd", "bases")
	for _, kind := range resources {
		paths = append(paths, filepath.Join(strings.TrimSpace(string(path)), "core/config/crd/bases", "cluster.x-k8s.io_"+kind+".yaml"))
	}
	api, cfg, _ := startAccess(t, &envtest.Environment{UseExistingCluster: new(false), ErrorIfCRDPathMissing: true, CRDDirectoryPaths: paths})
	ctx := t.Context()
	r, _ := accessExamples(t)
	mustAccess(t, api.Create(ctx, &core.Namespace{ObjectMeta: metav1.ObjectMeta{Name: r.Namespace}}))
	cluster := &capi.Cluster{ObjectMeta: metav1.ObjectMeta{Namespace: r.Namespace, Name: r.Name, Annotations: map[string]string{requestKey: "approved"}}}
	cluster.Spec.InfrastructureRef = capi.ContractVersionedObjectReference{APIGroup: infra.GroupVersion.Group, Kind: infraKind, Name: r.Name}
	mustAccess(t, api.Create(ctx, cluster))
	metadata := func(name string) metav1.ObjectMeta {
		return metav1.ObjectMeta{Name: name, Namespace: r.Namespace, Annotations: map[string]string{requestKey: "approved", clusterKey: string(cluster.UID)},
			OwnerReferences: []metav1.OwnerReference{{APIVersion: capi.GroupVersion.String(), Kind: clusterKind, Name: r.Name, UID: cluster.UID}}}
	}
	z := &infra.ZStackCluster{ObjectMeta: metadata(r.Name), Spec: infra.ZStackClusterSpec{Platform: infra.PlatformCloud,
		Project: r.Project, NetworkID: r.Network.ID, ConnectionSecret: r.ConnectionSecret, EndpointPolicy: infra.EndpointManaged}}
	mustAccess(t, api.Create(ctx, z))
	createPool := func(name string) *capi.MachineDeployment {
		md := &capi.MachineDeployment{ObjectMeta: metadata(name)}
		md.Spec.ClusterName = r.Name
		md.Spec.Replicas = new(int32(2))
		md.Spec.Selector.MatchLabels = map[string]string{capi.MachineDeploymentNameLabel: name}
		md.Spec.Template.Labels = md.Spec.Selector.MatchLabels
		spec := &md.Spec.Template.Spec
		spec.ClusterName, spec.Version = r.Name, r.KubernetesVersion
		spec.InfrastructureRef = capi.ContractVersionedObjectReference{APIGroup: infra.GroupVersion.Group, Kind: "ZStackMachineTemplate", Name: "worker"}
		spec.Bootstrap.ConfigRef = capi.ContractVersionedObjectReference{APIGroup: "bootstrap.cluster.x-k8s.io", Kind: "KubeadmConfigTemplate", Name: "join"}
		mustAccess(t, api.Create(ctx, md))
		return md
	}
	md := createPool(r.Name + "-workers")
	ms := &capi.MachineSet{ObjectMeta: metav1.ObjectMeta{Name: "workers-set", Namespace: r.Namespace,
		OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(md, capi.GroupVersion.WithKind(poolKind))}}}
	ms.Spec.ClusterName, ms.Spec.Template, ms.Spec.Selector = r.Name, md.Spec.Template, md.Spec.Selector
	mustAccess(t, api.Create(ctx, ms))
	f := &scaleFixture{admin: api, pool: md, other: createPool("another-pool"), set: ms,
		grant: ResizeGrant{Namespace: r.Namespace, Name: r.Name, ClusterUID: cluster.UID, InfrastructureUID: z.UID, PoolUID: md.UID, WorkerCapacity: 3, ValidUntil: time.Now().Add(time.Hour)}}
	f.actor(t, cfg)
	return f
}

func (f *scaleFixture) actor(t *testing.T, cfg *rest.Config) {
	t.Helper()
	ctx := t.Context()
	ns := f.grant.Namespace
	sa := &core.ServiceAccount{}
	decoder := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(fromDisk(t, "../../test/delivery/resize/rbac.yaml")), 4096)
	for _, obj := range []client.Object{sa, &rbac.Role{}, &rbac.RoleBinding{}, &rbac.ClusterRole{}, &rbac.ClusterRoleBinding{}} {
		mustAccess(t, decoder.Decode(obj))
		mustAccess(t, f.admin.Create(ctx, obj))
	}
	f.grant.Principal, f.grant.PrincipalUID = "system:serviceaccount:"+ns+":"+sa.Name, string(sa.UID)
	token := &auth.TokenRequest{}
	mustAccess(t, f.admin.SubResource("token").Create(ctx, sa, token))
	limited := rest.AnonymousClientConfig(cfg)
	limited.BearerToken = token.Status.Token
	f.operator = accessClient(t, limited)
	mustAccess(t, wait.PollUntilContextTimeout(ctx, 50*time.Millisecond, 10*time.Second, true, func(ctx context.Context) (bool, error) {
		_, err := ReadPool(ctx, f.operator, f.grant)
		return err == nil, nil
	}))
}

func (f *scaleFixture) addMachine(t *testing.T, name string) *capi.Machine {
	t.Helper()
	m := &capi.Machine{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: f.grant.Namespace, Labels: f.pool.Spec.Template.Labels,
		OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(f.set, capi.GroupVersion.WithKind("MachineSet"))}}, Spec: f.pool.Spec.Template.Spec}
	m.Spec.InfrastructureRef.Kind, m.Spec.InfrastructureRef.Name = "ZStackMachine", name
	m.Spec.Bootstrap.ConfigRef.Kind, m.Spec.Bootstrap.ConfigRef.Name = "KubeadmConfig", name
	mustAccess(t, f.admin.Create(t.Context(), m))
	return m
}

func (f *scaleFixture) observed(t *testing.T, actual int32) PoolStatus {
	t.Helper()
	ctx := t.Context()
	md := f.pool
	mustAccess(t, f.admin.Get(ctx, client.ObjectKeyFromObject(md), md))
	md.Status.Replicas, md.Status.ReadyReplicas, md.Status.ObservedGeneration = &actual, &actual, md.Generation
	mustAccess(t, f.admin.Status().Update(ctx, md))
	s, err := ReadPool(ctx, f.operator, f.grant)
	mustAccess(t, err)
	return s
}

func TestResizePool(t *testing.T) {
	f := resizeFixture(t)
	ctx := t.Context()
	f.addMachine(t, "worker-a")
	f.addMachine(t, "worker-b")
	s := f.observed(t, 2)
	if s.Phase != poolConverged {
		t.Fatal("missing initial convergence")
	}
	req := ResizeRequest{PoolUID: s.PoolUID, ResourceVersion: s.ResourceVersion, Replicas: 3}
	f.rejectInvalid(t, req)
	up, err := ResizePool(ctx, f.operator, f.grant, req)
	mustAccess(t, err)
	if up.Workers.Desired != 3 || up.Workers.Actual == nil || *up.Workers.Actual != 2 || up.Phase == poolConverged ||
		up.Workers.Generation <= s.Workers.Generation {
		t.Fatal("accepted update mistaken for convergence")
	}
	if _, err = ResizePool(ctx, f.operator, f.grant, req); err != errResizeConflict {
		t.Fatal("accepted stale request")
	}
	// The server must also enforce the original revision if a concurrent
	// write lands after the last local check.
	if _, err = applyResize(ctx, f.operator, f.grant, f.pool, 1); err != errResizeConflict {
		t.Fatal("scale ignored server-side resourceVersion")
	}
	if _, err = applyResize(ctx, f.operator, f.grant, f.other, 1); err != denied {
		t.Fatal("RBAC allowed another pool")
	}
	if err = f.operator.Update(ctx, f.pool); !apierrors.IsForbidden(err) {
		t.Fatal("unexpected full update authority")
	}
	pending := req
	pending.ResourceVersion, pending.Replicas = up.ResourceVersion, 1
	if _, err = ResizePool(ctx, f.operator, f.grant, pending); err == nil {
		t.Fatal("allowed concurrent resize before convergence")
	}
	m := f.addMachine(t, "worker-c")
	now := f.observed(t, 3)
	if now.Phase != poolConverged {
		t.Fatal("scale up did not converge")
	}
	req.ResourceVersion, req.Replicas = now.ResourceVersion, 2
	m.Annotations = map[string]string{capi.ExcludeNodeDrainingAnnotation: ""}
	mustAccess(t, f.admin.Update(ctx, m))
	if _, err = ResizePool(ctx, f.operator, f.grant, req); err == nil {
		t.Fatal("allowed skipping drain")
	}
	m.Annotations = nil
	mustAccess(t, f.admin.Update(ctx, m))
	down, err := ResizePool(ctx, f.operator, f.grant, req)
	mustAccess(t, err)
	if down.Workers.Desired != 2 || *down.Workers.Actual != 3 || down.Phase == poolConverged {
		t.Fatal("premature convergence")
	}
	f.checkDrain(t, m)
	var other capi.MachineDeployment
	mustAccess(t, f.admin.Get(ctx, client.ObjectKeyFromObject(f.other), &other))
	if other.ResourceVersion != f.other.ResourceVersion || *other.Spec.Replicas != 2 {
		t.Fatal("other pool changed")
	}
}

func (f *scaleFixture) rejectInvalid(t *testing.T, req ResizeRequest) {
	t.Helper()
	noop := req
	noop.Replicas = 2
	same, err := ResizePool(t.Context(), f.operator, f.grant, noop)
	mustAccess(t, err)
	if same.ResourceVersion != req.ResourceVersion {
		t.Fatal("idempotent request wrote state")
	}
	badPool := req
	badPool.PoolUID = f.other.UID
	if _, err = ResizePool(t.Context(), f.operator, f.grant, badPool); err != errResizeConflict {
		t.Fatal("accepted wrong request pool")
	}
	for _, n := range []int32{-1, 0, 4} {
		bad := req
		bad.Replicas = n
		_, err := ResizePool(t.Context(), f.operator, f.grant, bad)
		issue, ok := errors.AsType[*FieldError](err)
		if !ok || issue.Field != "workers.replicas" || n > 3 && issue.Reason != "QuotaExceeded" {
			t.Fatal("invalid count not rejected", n, err)
		}
	}
	for _, change := range []func(*ResizeGrant){
		func(g *ResizeGrant) { g.ClusterUID = "replacement-cluster" },
		func(g *ResizeGrant) { g.InfrastructureUID = "replacement-infra" },
		func(g *ResizeGrant) { g.PoolUID = f.other.UID },
		func(g *ResizeGrant) { g.PrincipalUID = "replacement-principal" },
		func(g *ResizeGrant) { g.ValidUntil = time.Now().Add(-time.Minute) },
	} {
		bad := f.grant
		change(&bad)
		if _, err := ResizePool(t.Context(), f.operator, bad, req); err != denied {
			t.Fatal("accepted foreign or expired grant")
		}
	}
	old, err := ReadPool(t.Context(), f.operator, f.grant)
	mustAccess(t, err)
	if old.ResourceVersion != req.ResourceVersion || old.Workers.Desired != 2 {
		t.Fatal("rejected requests changed declaration")
	}
}

// The apiserver enforces the real eviction policy. envtest has no kubelet,
// disruption controller or CAPI controller, so advance their status explicitly.
func (f *scaleFixture) checkDrain(t *testing.T, m *capi.Machine) {
	t.Helper()
	ctx := t.Context()
	ns := f.grant.Namespace
	labels := map[string]string{"app": "protected"}
	pod := &core.Pod{ObjectMeta: metav1.ObjectMeta{Name: "sensitive-pod", Namespace: ns, Labels: labels},
		Spec: core.PodSpec{Containers: []core.Container{{Name: "web", Image: "example.invalid/web"}}, NodeName: m.Name,
			AutomountServiceAccountToken: new(false), TerminationGracePeriodSeconds: new(int64(0))}}
	mustAccess(t, f.admin.Create(ctx, pod))
	pod.Status.Phase = core.PodRunning
	pod.Status.Conditions = []core.PodCondition{{Type: core.PodReady, Status: core.ConditionTrue}}
	mustAccess(t, f.admin.Status().Update(ctx, pod))
	minimum := intstr.FromInt32(1)
	pdb := &policy.PodDisruptionBudget{ObjectMeta: metav1.ObjectMeta{Name: "budget", Namespace: ns},
		Spec: policy.PodDisruptionBudgetSpec{Selector: &metav1.LabelSelector{MatchLabels: labels}, MinAvailable: &minimum}}
	mustAccess(t, f.admin.Create(ctx, pdb))
	pdb.Status = policy.PodDisruptionBudgetStatus{ObservedGeneration: pdb.Generation, CurrentHealthy: 1, DesiredHealthy: 1, ExpectedPods: 1}
	mustAccess(t, f.admin.Status().Update(ctx, pdb))
	m.Finalizers = []string{"test.example.com/drain"}
	mustAccess(t, f.admin.Update(ctx, m))
	mustAccess(t, f.admin.Delete(ctx, m))
	mustAccess(t, f.admin.Get(ctx, client.ObjectKeyFromObject(m), m))
	evict := func() error {
		return f.admin.SubResource("eviction").Create(ctx, pod, &policy.Eviction{ObjectMeta: metav1.ObjectMeta{Name: pod.Name, Namespace: ns}})
	}
	err := evict()
	if !apierrors.IsTooManyRequests(err) {
		t.Fatalf("expected eviction rejection, got %v", err)
	}
	m.Status.ObservedGeneration = m.Generation
	m.Status.Conditions = []metav1.Condition{{Type: capi.MachineDeletingCondition, Status: metav1.ConditionTrue,
		Reason: capi.MachineDeletingDrainingNodeReason, ObservedGeneration: m.Generation, LastTransitionTime: metav1.Now(),
		Message: pod.Name + " " + err.Error()}}
	mustAccess(t, f.admin.Status().Update(ctx, m))
	blocked := f.observed(t, 2)
	if blocked.Phase != drainBlocked || len(blocked.Deleting) != 1 || blocked.Deleting[0].Reason != pdbBlocked || blocked.Deleting[0].MachineUID != m.UID || blocked.Deleting[0].Action == "" {
		t.Fatalf("PDB not reported, %v", blocked)
	}
	b, err := json.Marshal(blocked)
	mustAccess(t, err)
	if strings.Contains(string(b), pod.Name) {
		t.Fatal("leaked condition message")
	}
	mustAccess(t, f.admin.Get(ctx, client.ObjectKeyFromObject(pod), pod))
	if pod.DeletionTimestamp != nil {
		t.Fatal("protected pod deleted")
	}
	mustAccess(t, f.admin.Delete(ctx, pdb))
	mustAccess(t, evict())
	m.Status.Conditions[0].Reason = capi.MachineDeletingWaitingForInfrastructureDeletionReason
	mustAccess(t, f.admin.Status().Update(ctx, m))
	if s := f.observed(t, 2); s.Phase != draining || len(s.Deleting) != 1 || s.Deleting[0].Reason != capi.MachineDeletingWaitingForInfrastructureDeletionReason {
		t.Fatal("missing progress after release")
	}
	m.Finalizers = nil
	mustAccess(t, f.admin.Update(ctx, m))
	if s := f.observed(t, 2); s.Phase != poolConverged || len(s.Deleting) != 0 {
		t.Fatal("pool not converged after release")
	}
}

func TestResizePoolProgress(t *testing.T) {
	md := &capi.MachineDeployment{}
	md.Generation = 2
	md.Spec.Replicas = new(int32(1))
	md.Status.Replicas, md.Status.ReadyReplicas, md.Status.ObservedGeneration = md.Spec.Replicas, md.Spec.Replicas, 1
	m := &capi.Machine{ObjectMeta: metav1.ObjectMeta{Name: "worker", Generation: 2}}
	read := func() PoolStatus { return poolProgress(md, []*capi.Machine{m}) }
	if read().Phase == poolConverged {
		t.Fatal("accepted stale pool status")
	}
	md.Status.ObservedGeneration = md.Generation
	m.DeletionTimestamp = new(metav1.Now())
	m.Status.Conditions = []metav1.Condition{{Type: capi.MachineDeletingCondition, Status: metav1.ConditionTrue,
		Reason: capi.MachineDeletingDrainingNodeReason, ObservedGeneration: 1, Message: "cannot evict pod as it would violate the pod's disruption budget."}}
	if read().Phase != draining {
		t.Fatal("attributed stale PDB rejection to current drain")
	}
	m.Status.Conditions[0].ObservedGeneration = m.Generation
	m.Status.Conditions[0].Message = "Waiting for Pod termination"
	if read().Phase != draining {
		t.Fatal("attributed delay to PDB without evidence")
	}
}
