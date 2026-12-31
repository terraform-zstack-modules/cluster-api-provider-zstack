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

package retirement_test

import (
	"context"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	apps "k8s.io/api/apps/v1"
	coord "k8s.io/api/coordination/v1"
	core "k8s.io/api/core/v1"
	policy "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/rest"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/registration"
	r "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/retirement"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
)

func TestManagement(t *testing.T) {
	g := NewWithT(t)
	module, e := exec.CommandContext(t.Context(), "go", "list", "-m", "-f", "{{.Dir}}",
		"sigs.k8s.io/cluster-api").Output()
	g.Expect(e).NotTo(HaveOccurred())
	crd := "core/config/crd/bases/cluster.x-k8s.io_clusters.yaml"
	env := &envtest.Environment{UseExistingCluster: new(false), ErrorIfCRDPathMissing: true, CRDDirectoryPaths: []string{
		"../../../config/crd/bases", filepath.Join(strings.TrimSpace(string(module)), crd)}}
	cfg, e := env.Start()
	g.Expect(e).NotTo(HaveOccurred())
	t.Cleanup(func() { g.Expect(env.Stop()).To(Succeed()) })
	scheme := runtime.NewScheme()
	for _, register := range []func(*runtime.Scheme) error{core.AddToScheme,
		coord.AddToScheme, apps.AddToScheme, policy.AddToScheme, capi.AddToScheme, infra.AddToScheme} {
		g.Expect(register(scheme)).To(Succeed())
	}
	api, e := client.New(cfg, client.Options{Scheme: scheme})
	g.Expect(e).NotTo(HaveOccurred())
	t.Run("unsubmitted", func(t *testing.T) { cancel(t, api, false) })
	t.Run("partial", func(t *testing.T) { cancel(t, api, true) })
	t.Run("eviction", func(t *testing.T) { drain(t, api, cfg) })
}

type ledger struct {
	r.Snapshot
	history registration.History
}

func (l *ledger) ReadOriginal(context.Context, approval.Target) (registration.History, error) {
	if l.NoSubmission {
		return registration.History{}, registration.ErrOwner
	}
	return l.history, nil
}
func (l *ledger) Withdraw(context.Context, approval.Target, string) error { return r.ErrDenied }
func (l *ledger) Observe(context.Context, approval.Target) (r.Snapshot, error) {
	return l.Snapshot, nil
}
func (l *ledger) RecordHandoff(_ context.Context, s r.Snapshot) error {
	if len(s.Machines) != 0 || l.Revision != s.Revision {
		return r.ErrDenied
	}
	return nil
}
func (l *ledger) Apply(_ context.Context, w r.Work) error {
	if w.Phase != r.Fence || w.Target != l.Target {
		return r.ErrDenied
	}
	l.Fenced = true
	l.Revision = "2"
	return context.DeadlineExceeded
}

type release struct {
	calls int
	fail  bool
}

func (v *release) Release(context.Context, approval.Target) error {
	v.calls++
	if v.fail {
		return context.DeadlineExceeded
	}
	return nil
}

func cancel(t *testing.T, api client.Client, partial bool) {
	ctx := t.Context()
	g := NewWithT(t)
	owner := webhook.RequestOwner{Principal: "member", ConnectionID: "conn", PolicyUID: "policy"}
	raw, e := json.Marshal(owner)
	g.Expect(e).NotTo(HaveOccurred())
	req := &infra.ZStackClusterRequest{ObjectMeta: meta.ObjectMeta{
		Namespace: meta.NamespaceDefault, GenerateName: "cancel-",
		Annotations: map[string]string{infra.RequestOwnerAnnotation: string(raw)},
		Finalizers:  []string{infra.RequestFinalizer}},
		Spec: infra.ZStackClusterRequestSpec{IdentityRef: "site", PolicyRef: "policy",
			KubernetesVersion: "v1.37.4", ControlPlaneReplicas: 1, WorkerReplicas: 1}}
	g.Expect(api.Create(ctx, req)).To(Succeed())
	ref := approval.Target{Key: client.ObjectKeyFromObject(req), UID: req.UID}
	g.Expect(api.Delete(ctx, req)).To(Succeed())
	l := &ledger{Snapshot: r.Snapshot{Target: ref, Owner: owner,
		Binding: lease.Binding{RequestUID: req.UID}, Revision: "1", NoSubmission: !partial,
		HistoryComplete: true, ObjectsGone: true, ExternalPreserved: true, GrantsGone: true,
		ProbesGone: true, Unexplained: new(int), ValidUntil: time.Now().Add(time.Minute)}}
	address, quota := &release{fail: true}, &release{}
	advance := func(want r.Phase, failed bool) {
		t.Helper()
		ctl := r.Reconciler{API: api, Source: l, Journal: l, Addresses: address, Quota: quota}
		got, err := ctl.Reconcile(ctx, ref)
		g.Expect(got).To(Equal(want))
		g.Expect(err != nil).To(Equal(failed))
	}
	advance(r.Fence, true)
	advance(r.Waiting, false)
	l.SubmissionSettled = true
	if partial {
		cl := &capi.Cluster{ObjectMeta: meta.ObjectMeta{Namespace: req.Namespace, Name: req.Name,
			Annotations: map[string]string{
				"infrastructure.cluster.x-k8s.io/delivery-request": "original"}}}
		cl.Spec.InfrastructureRef = capi.ContractVersionedObjectReference{
			APIGroup: infra.GroupVersion.Group, Kind: "ZStackCluster", Name: req.Name}
		g.Expect(api.Create(ctx, cl)).To(Succeed())
		l.Binding.ClusterUID = cl.UID
		h := registration.History{Target: ref, Principal: owner.Principal,
			PolicyUID: owner.PolicyUID, Declaration: "original",
			Objects: map[string]types.UID{"Cluster/" + req.Name: cl.UID}}
		h.Original.Namespace = req.Namespace
		h.Original.Name = req.Name
		h.Frontend.ConnectionID = owner.ConnectionID
		l.history = h
		l.ObjectsGone = false
		advance(r.Delete, false)
		g.Expect(apierrors.IsNotFound(api.Get(ctx, ref.Key, &capi.Cluster{}))).To(BeTrue())
		other := &capi.Cluster{ObjectMeta: meta.ObjectMeta{Namespace: req.Namespace,
			Name: req.Name}, Spec: cl.Spec}
		g.Expect(api.Create(ctx, other)).To(Succeed())
		advance(r.Blocked, true)
		g.Expect(api.Get(ctx, ref.Key, other)).To(Succeed())
		g.Expect(api.Delete(ctx, other)).To(Succeed())
		l.ObjectsGone = true
	}
	*l.Unexplained = 1
	advance(r.Blocked, true)
	*l.Unexplained = 0
	advance(r.Release, true)
	g.Expect(quota.calls).To(BeZero())
	g.Expect(api.Get(ctx, ref.Key, req)).To(Succeed())
	address.fail = false
	advance(r.Done, false)
	g.Expect(apierrors.IsNotFound(api.Get(ctx, ref.Key, req))).To(BeTrue())
	g.Expect(quota.calls).To(Equal(1))
}

func drain(t *testing.T, api client.Client, cfg *rest.Config) {
	g := NewWithT(t)
	ctx := t.Context()
	create := func(o client.Object) { g.Expect(api.Create(ctx, o)).To(Succeed()) }
	var system core.Namespace
	g.Expect(api.Get(ctx, client.ObjectKey{Name: meta.NamespaceSystem}, &system)).To(Succeed())
	b := c.Binding{Scope: c.Scope{Namespace: meta.NamespaceDefault, ConnectionID: "conn",
		Platform: c.Cloud, Project: "project"}, VMUUID: strings.Repeat("a", 32),
		ClusterUID: "cluster", MachineUID: "machine"}
	op := c.Operation{Binding: b, Action: c.Create, ID: "create"}
	machine := &capi.Machine{ObjectMeta: meta.ObjectMeta{Name: "worker",
		Namespace: b.Scope.Namespace, UID: types.UID(b.MachineUID)}}
	machine.Spec.ProviderID = identity.ProviderID(b)
	machine.Spec.ClusterName = "demo"
	machine.Status.NodeRef.Name = "node-" + b.VMUUID
	node := &core.Node{ObjectMeta: meta.ObjectMeta{Name: machine.Status.NodeRef.Name,
		Annotations: map[string]string{capi.ClusterNameAnnotation: machine.Spec.ClusterName,
			capi.MachineAnnotation:          machine.Name,
			capi.ClusterNamespaceAnnotation: machine.Namespace}},
		Spec: core.NodeSpec{ProviderID: machine.Spec.ProviderID}}
	create(node)
	node.Status.NodeInfo.BootID = "boot"
	node.Status.Addresses = []core.NodeAddress{{Address: "192.0.2.5", Type: core.NodeInternalIP}}
	g.Expect(api.Status().Update(ctx, node)).To(Succeed())
	now := meta.NewMicroTime(time.Now())
	create(&coord.Lease{ObjectMeta: meta.ObjectMeta{Namespace: "kube-node-lease",
		Name: node.Name, OwnerReferences: []meta.OwnerReference{{Kind: "Node", APIVersion: "v1",
			UID: node.UID, Name: node.Name}}}, Spec: coord.LeaseSpec{HolderIdentity: &node.Name,
		LeaseDurationSeconds: new(int32(45)), RenewTime: &now}})
	evidence := identity.NodeEvidence{Machine: machine, Operation: op,
		InfrastructureID: machine.Spec.ProviderID, PinnedUID: node.UID,
		Instance: c.Instance{Binding: b, State: c.Present, Running: true, Protected: true,
			Addresses: []string{"192.0.2.5"}}}
	d, e := r.NewDrainer(cfg, system.UID, func(context.Context, r.Work) (identity.NodeEvidence, string, error) {
		return evidence, "boot", nil
	})
	g.Expect(e).NotTo(HaveOccurred())
	work := r.Work{Phase: r.Drain,
		Target: approval.Target{Key: client.ObjectKey{Name: "demo", Namespace: b.Scope.Namespace},
			UID: "request"}, Revision: "rev", Original: r.Original{Create: op, InfrastructureUID: "infra"}}
	advance := func(want error) {
		t.Helper()
		done, err := d.Advance(ctx, work)
		g.Expect(done).To(BeFalse())
		if want == nil {
			g.Expect(err).NotTo(HaveOccurred())
		} else {
			g.Expect(err).To(MatchError(want))
		}
	}
	advance(nil)
	g.Expect(api.Get(ctx, client.ObjectKeyFromObject(node), node)).To(Succeed())
	g.Expect(node.Spec.Unschedulable).To(BeTrue())
	labels := map[string]string{"test": "budget"}
	set := &apps.ReplicaSet{ObjectMeta: meta.ObjectMeta{Namespace: meta.NamespaceDefault,
		Name: "guard"},
		Spec: apps.ReplicaSetSpec{Selector: &meta.LabelSelector{MatchLabels: labels},
			Template: core.PodTemplateSpec{ObjectMeta: meta.ObjectMeta{Labels: labels},
				Spec: core.PodSpec{Containers: []core.Container{{Name: "main", Image: "example.invalid/app"}}}}}}
	create(set)
	pod := &core.Pod{ObjectMeta: meta.ObjectMeta{Namespace: set.Namespace, Name: "guarded",
		Labels: labels, OwnerReferences: []meta.OwnerReference{
			*meta.NewControllerRef(set, apps.SchemeGroupVersion.WithKind("ReplicaSet"))}},
		Spec: set.Spec.Template.Spec}
	pod.Spec.NodeName = node.Name
	create(pod)
	pdb := &policy.PodDisruptionBudget{ObjectMeta: meta.ObjectMeta{Namespace: set.Namespace,
		Name: "keep"}, Spec: policy.PodDisruptionBudgetSpec{Selector: set.Spec.Selector,
		MinAvailable: new(intstr.FromInt32(1))}}
	create(pdb)
	pdb.Status.ObservedGeneration = pdb.Generation
	pdb.Status.ExpectedPods = 1
	pdb.Status.DesiredHealthy = 1
	pdb.Status.CurrentHealthy = 1
	g.Expect(api.Status().Update(ctx, pdb)).To(Succeed())
	pod.Status.Phase = core.PodRunning
	pod.Status.Conditions = []core.PodCondition{{Type: core.PodReady, Status: core.ConditionTrue}}
	g.Expect(api.Status().Update(ctx, pod)).To(Succeed())
	advance(r.ErrBudget)
	g.Expect(api.Get(ctx, client.ObjectKeyFromObject(pod), pod)).To(Succeed())
	g.Expect(pod.DeletionTimestamp).To(BeNil())
	evidence.PinnedUID = "foreign"
	advance(r.ErrDenied)
	evidence.PinnedUID = node.UID
	g.Expect(api.Delete(ctx, pdb)).To(Succeed())
	advance(nil)
	g.Expect(api.Get(ctx, client.ObjectKeyFromObject(pod), pod)).To(Succeed())
	g.Expect(pod.DeletionTimestamp).NotTo(BeNil())
}
