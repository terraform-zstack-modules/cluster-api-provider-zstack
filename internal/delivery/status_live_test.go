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
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	kcp "sigs.k8s.io/cluster-api/api/controlplane/kubeadm/v1beta2"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	strict "sigs.k8s.io/json"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/workload"
)

type simulated struct {
	c.Compute
	workload.Snapshot
	addresses map[c.Binding]string
	calls     int
}

func (s *simulated) Readiness(_ context.Context, _ *capi.Cluster, _ *infra.ZStackCluster) (workload.Snapshot, error) {
	s.ObservedAt = time.Now()
	return s.Snapshot, nil
}

func (s *simulated) WithSession(ctx context.Context, _ identity.Request, fn func(context.Context, c.Compute)) error {
	fn(ctx, s)
	return nil
}

func (s *simulated) LookupVM(_ context.Context, b c.Binding) ([]c.Instance, c.Reason) {
	s.calls++
	return []c.Instance{{Binding: b, State: c.Present, Running: true, Protected: true, Addresses: []string{s.addresses[b]}}}, c.NoFailure
}

func graph(t *testing.T) (observer, ViewGrant, *simulated) {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{capi.AddToScheme, kcp.AddToScheme, infra.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	g := ViewGrant{Namespace: "team-a", Name: "sample", ClusterUID: "sample-cluster-uid", InfrastructureUID: "sample-infrastructure-uid"}
	metaFor := func(name string, uid types.UID) metav1.ObjectMeta {
		return metav1.ObjectMeta{Name: name, Namespace: g.Namespace, UID: uid, Generation: 1,
			Annotations:     map[string]string{requestKey: "hash", clusterKey: string(g.ClusterUID)},
			OwnerReferences: []metav1.OwnerReference{{Kind: clusterKind, APIVersion: capi.GroupVersion.String(), Name: g.Name, UID: g.ClusterUID}}}
	}
	owner := &capi.Cluster{ObjectMeta: metaFor(g.Name, g.ClusterUID)}
	owner.OwnerReferences = nil
	owner.Status.ObservedGeneration = owner.Generation
	owner.Spec.InfrastructureRef = capi.ContractVersionedObjectReference{Kind: infraKind, Name: g.Name, APIGroup: infra.GroupVersion.Group}
	owner.Spec.ControlPlaneRef.Name = g.Name + "-cp"
	owner.Spec.ClusterNetwork.Pods.CIDRBlocks = []string{"10.244.0.0/16"}
	owner.Spec.ClusterNetwork.Services.CIDRBlocks = []string{"10.96.0.0/12"}
	owner.Spec.ControlPlaneEndpoint = capi.APIEndpoint{Host: "192.0.2.24", Port: 6443}
	ic := &infra.ZStackCluster{ObjectMeta: metaFor(g.Name, g.InfrastructureUID)}
	ic.Spec = infra.ZStackClusterSpec{Platform: infra.PlatformCloud, Project: "project-a", ConnectionSecret: "login",
		EndpointPolicy: infra.EndpointManaged, NetworkID: strings.Repeat("2", 32), ControlPlaneEndpoint: &owner.Spec.ControlPlaneEndpoint}
	scope := c.Scope{Platform: c.Cloud, ConnectionID: "demo-cloud", Namespace: g.Namespace, Project: ic.Spec.Project}
	binding := cluster.Binding{Policy: ic.Spec.EndpointPolicy, Endpoint: owner.Spec.ControlPlaneEndpoint,
		ReservationID: "sample-reservation", Key: network.Key{Scope: scope, NetworkID: ic.Spec.NetworkID, ClusterUID: string(g.ClusterUID)}}
	raw, err := binding.Encode()
	if err != nil {
		t.Fatal(err)
	}
	ic.Annotations[infra.ClusterBindingAnnotation] = raw
	ic.Status.Conditions = []metav1.Condition{{Type: capi.ReadyCondition, Status: metav1.ConditionTrue, ObservedGeneration: 1}}
	cp := &kcp.KubeadmControlPlane{ObjectMeta: metaFor(g.Name+"-cp", "cp")}
	cp.Spec.Version = "v1.37.4"
	cp.Spec.Replicas = new(int32(1))
	cp.Status.Replicas, cp.Status.ReadyReplicas, cp.Status.ObservedGeneration = cp.Spec.Replicas, cp.Spec.Replicas, 1
	md := &capi.MachineDeployment{ObjectMeta: metaFor(g.Name+"-workers", "md")}
	md.Spec.Replicas = new(int32(2))
	md.Spec.ClusterName, md.Spec.Template.Spec.ClusterName, md.Spec.Template.Spec.Version = g.Name, g.Name, cp.Spec.Version
	md.Status.Replicas, md.Status.ReadyReplicas, md.Status.ObservedGeneration = md.Spec.Replicas, md.Spec.Replicas, 1
	ms := &capi.MachineSet{ObjectMeta: metaFor("set", "set")}
	ms.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(md, capi.GroupVersion.WithKind(poolKind))}
	ms.Spec.ClusterName = g.Name
	api := fake.NewClientBuilder().WithScheme(scheme).WithObjects(owner, ic, cp, md, ms).Build()
	path := filepath.Join(t.TempDir(), "registration.json")
	data := fromDisk(t, "../registration/testdata/registration.json")
	data = bytes.ReplaceAll(data, []byte("2000-01-01T00:00:00Z"), []byte(time.Now().Add(time.Hour).Format(time.RFC3339)))
	if err = os.WriteFile(path, data, 0400); err != nil {
		t.Fatal(err)
	}
	store := registration.Store{Path: path, Reader: api}
	ready := workload.Component{Installed: true, Ready: true, Desired: 3}
	sim := &simulated{addresses: map[c.Binding]string{}, Snapshot: workload.Snapshot{ClusterUID: g.ClusterUID,
		Calico: ready, Controllers: ready, DNS: ready, DNSPublished: true}}
	for i := range 3 {
		m := &capi.Machine{ObjectMeta: metaFor(fmt.Sprintf("m%d", i), types.UID(fmt.Sprintf("machine-%d", i)))}
		m.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(ms, capi.GroupVersion.WithKind("MachineSet"))}
		m.Spec.ClusterName, m.Spec.Version = g.Name, cp.Spec.Version
		v := &infra.ZStackMachine{ObjectMeta: metaFor("vm-"+m.Name, types.UID("vm-"+m.Name))}
		v.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(m, capi.GroupVersion.WithKind("Machine"))}
		v.Spec.NetworkID, v.Spec.ImageID = ic.Spec.NetworkID, strings.Repeat("3", 32)
		v.Spec.OfferingID, v.Spec.RootDiskGiB = strings.Repeat("5", 32), 32
		m.Spec.InfrastructureRef = capi.ContractVersionedObjectReference{Name: v.Name, Kind: "ZStackMachine", APIGroup: infra.GroupVersion.Group}
		if i == 0 {
			m.Labels = map[string]string{capi.MachineControlPlaneLabel: ""}
			m.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(cp, kcp.GroupVersion.WithKind(kcpKind))}
			v.Spec.OfferingID, v.Spec.RootDiskGiB = strings.Repeat("4", 32), 48
		}
		addLink(t, api, store, owner, ic, m, v, scope, sim, i)
	}
	return observer{api: api, store: store, sessions: sim, source: sim}, g, sim
}

func addLink(t *testing.T, api client.Client, store registration.Store, owner *capi.Cluster, ic *infra.ZStackCluster,
	m *capi.Machine, v *infra.ZStackMachine, scope c.Scope, sim *simulated, i int) {
	t.Helper()
	ctx := t.Context()
	for _, o := range []client.Object{m, v} {
		if err := api.Create(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	scoped, err := store.CheckMachine(ctx, owner, ic, m, v)
	if err != nil {
		t.Fatal(err)
	}
	bindings := identity.BindingStore{Reader: api, Writer: api, Authorize: store.Authorize}
	target := identity.BindingTarget{Key: client.ObjectKeyFromObject(v), InfrastructureUID: v.UID, MachineUID: m.UID,
		ClusterUID: owner.UID, Scope: scope}
	op, err := bindings.Ensure(scoped, target)
	if err != nil {
		t.Fatal(err)
	}
	if err = api.Get(ctx, target.Key, v); err != nil {
		t.Fatal(err)
	}
	id := identity.ProviderID(op.Binding)
	v.Spec.ProviderID, m.Spec.ProviderID = id, id
	m.Status.ObservedGeneration = m.Generation
	m.Status.NodeRef.Name = "node-" + op.Binding.VMUUID
	n := core.Node{ObjectMeta: metav1.ObjectMeta{Name: m.Status.NodeRef.Name, UID: types.UID("node-" + m.Name),
		Annotations: map[string]string{capi.ClusterNameAnnotation: owner.Name, capi.ClusterNamespaceAnnotation: owner.Namespace,
			capi.MachineAnnotation: m.Name}}}
	n.Spec.ProviderID = id
	if i == 0 {
		n.Labels = map[string]string{"node-role.kubernetes.io/control-plane": ""}
	}
	n.Status.NodeInfo.KubeletVersion = m.Spec.Version
	n.Status.Conditions = []core.NodeCondition{{Type: core.NodeReady, Status: core.ConditionTrue}}
	ip := fmt.Sprintf("192.0.2.%d", 24+i)
	sim.addresses[op.Binding] = ip
	n.Status.Addresses = []core.NodeAddress{{Type: core.NodeInternalIP, Address: ip}}
	sim.Nodes = append(sim.Nodes, n)
	v.Annotations[infra.NodeUIDAnnotation] = string(n.UID)
	v.Status.Conditions = ic.Status.Conditions
	v.Status.Operation = &infra.OperationReceipt{Type: "Create", ID: op.ID, Phase: "Confirmed"}
	for _, o := range []client.Object{v, m} {
		if err := api.Update(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLiveStatus(t *testing.T) {
	r, g, sim := graph(t)

	s, err := r.observe(t.Context(), g)
	if err != nil || len(s.Blockers) != 0 || len(s.Operations) != 3 || !s.Report.CanProbe() {
		t.Fatalf("observe: %v %+v %+v", err, s.Blockers, s.Report.Blockers)
	}
	sim.Calico.Ready = false
	sim.Calico.Installed = false
	s, err = r.observe(t.Context(), g)
	if err != nil || s.Report.CanProbe() || sim.calls != 6 || len(s.Report.Blockers) == 0 || s.Report.Blockers[0].Reason != "CNIMissing" {
		t.Fatal("did not detect missing network", err)
	}
	g.ClusterUID = "foreign"
	if _, err = r.observe(t.Context(), g); err != denied || sim.calls != 6 {
		t.Fatal("crossed UID")
	}
}

func TestLiveDiagnosticsRecovery(t *testing.T) {
	r, g, _ := graph(t)
	key := client.ObjectKey{Namespace: g.Namespace, Name: "vm-m1"}
	obj := new(infra.ZStackMachine)
	if err := r.api.Get(t.Context(), key, obj); err != nil {
		t.Fatal(err)
	}
	const marker = "SENSITIVE-DIAGNOSTIC-SAMPLE"
	check := func(want bool) {
		t.Helper()
		if err := r.api.(client.Client).Update(t.Context(), obj); err != nil {
			t.Fatal(err)
		}
		s, err := r.observe(t.Context(), g)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		s.evaluate([]cluster.ProbeEvidence{evidence(s.Report, now.Add(-3*time.Second), 'd')}, now, time.Minute)
		if !s.BusinessReady || len(s.Blockers) > 0 {
			t.Fatal("optional evidence changed readiness")
		}
		if want && (len(s.Diagnostics) != 1 || s.Diagnostics[0].Object != key.Name || s.Diagnostics[0].Reason != "CleanupUnavailable") {
			t.Fatal("missing unknown cleanup notice")
		}
		data, err := json.Marshal(s)
		if err != nil || bytes.Contains(data, []byte(marker)) || bytes.Contains(data, []byte(`"Diagnostics"`)) != want {
			t.Fatal("unsafe or stale status")
		}
		// report-only and scale consumers strictly decode WorkloadReport.
		raw, err := json.Marshal(s.Report)
		var report cluster.WorkloadReport
		if err != nil || bytes.Contains(raw, []byte("Diagnostics")) {
			t.Fatal("changed report-only format")
		}
		if issues, err := strict.UnmarshalStrict(raw, &report); err != nil || len(issues) != 0 || !report.CanProbe() {
			t.Fatal("incompatible probe report")
		}
	}
	cond := metav1.Condition{Type: "BootstrapCleanupComplete", Status: metav1.ConditionUnknown,
		ObservedGeneration: obj.Generation, Reason: "CleanupUnavailable", Message: marker}
	obj.Status.Conditions = append(obj.Status.Conditions, cond)
	check(true)
	obj.Status.Conditions[1].Status = metav1.ConditionTrue
	obj.Status.Conditions[1].Reason = "BootstrapRemovalConfirmed"
	check(false)
}
