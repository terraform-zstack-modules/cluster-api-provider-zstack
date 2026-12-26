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

package cluster

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/workload"
)

const cloudTaint = "node.cloudprovider.kubernetes.io/uninitialized"

type round struct {
	target   WorkloadTarget
	snapshot workload.Snapshot
	failure  error
	stale    bool
}

func (f *round) Readiness(context.Context, *clusterv1.Cluster, *infrav1.ZStackCluster) (workload.Snapshot, error) {
	snap := f.snapshot
	if !f.stale {
		snap.ObservedAt = time.Now()
	}
	return snap, f.failure
}

func sampleRound(t *testing.T) *round {
	t.Helper()
	base := newObservation()
	base.owner.Name = "test"
	base.owner.Spec.ControlPlaneEndpoint = base.result.Endpoint
	base.infra.Spec.ControlPlaneEndpoint = &base.result.Endpoint
	b := Binding{Policy: infrav1.EndpointManaged, ReservationID: base.result.ReservationID, Endpoint: base.result.Endpoint}
	b.Key.Scope = base.scope
	b.Key.NetworkID = base.infra.Spec.NetworkID
	b.Key.ClusterUID = string(base.owner.UID)
	raw, err := b.Encode()
	if err != nil {
		t.Fatal(err)
	}
	base.infra.Annotations = map[string]string{infrav1.ClusterBindingAnnotation: raw}
	ready := workload.Component{Installed: true, Ready: true, Desired: 3, Available: 3}
	f := &round{target: WorkloadTarget{Owner: base.owner, Infrastructure: base.infra, Workers: 2, Version: "v1.37.4"},
		snapshot: workload.Snapshot{ClusterUID: base.owner.UID, Calico: ready, Controllers: ready, DNS: ready, DNSPublished: true}}
	for i := 1; i <= 3; i++ {
		uuid := fmt.Sprintf("%032x", i)
		binding := c.Binding{Scope: base.scope, ClusterUID: b.Key.ClusterUID, MachineUID: "machine-" + uuid, VMUUID: uuid}
		m := &clusterv1.Machine{}
		m.Name, m.Namespace, m.UID = binding.MachineUID, base.scope.Namespace, types.UID(binding.MachineUID)
		m.Spec.ClusterName = base.owner.Name
		m.Spec.Version = f.target.Version
		m.Spec.ProviderID = identity.ProviderID(binding)
		m.Status.NodeRef.Name = "node-" + uuid
		var n corev1.Node
		n.Name, n.UID, n.Spec.ProviderID = m.Status.NodeRef.Name, types.UID("uid-"+uuid), m.Spec.ProviderID
		n.Annotations = map[string]string{clusterv1.ClusterNameAnnotation: m.Spec.ClusterName, clusterv1.ClusterNamespaceAnnotation: m.Namespace, clusterv1.MachineAnnotation: m.Name}
		ip := fmt.Sprintf("192.0.2.%d", i)
		n.Status.Addresses = []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: ip}}
		n.Status.NodeInfo.KubeletVersion = f.target.Version
		n.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}
		if i == 1 {
			m.Labels = map[string]string{clusterv1.MachineControlPlaneLabel: ""}
			n.Labels = map[string]string{"node-role.kubernetes.io/control-plane": ""}
			n.Spec.Taints = []corev1.Taint{{Key: "node-role.kubernetes.io/control-plane", Effect: corev1.TaintEffectNoSchedule}}
		}
		evidence := identity.NodeEvidence{Operation: c.Operation{Action: c.Create, Binding: binding, ID: uuid},
			Instance: c.Instance{Binding: binding, Running: true, Protected: true, State: c.Present, Addresses: []string{ip}},
			Machine:  m, InfrastructureID: m.Spec.ProviderID, PinnedUID: n.UID}
		f.target.Members = append(f.target.Members, evidence)
		f.snapshot.Nodes = append(f.snapshot.Nodes, n)
	}
	return f
}

func (f *round) observe(t *testing.T, reason string) WorkloadReport {
	t.Helper()
	got := ObserveWorkload(t.Context(), f, f.target)
	if got.CanProbe() != (reason == "") {
		t.Fatalf("unexpected eligibility for %s", reason)
	}
	if reason == "" {
		return got
	}
	for _, b := range got.Blockers {
		if b.Reason == reason && b.Stage != "" && b.Object != "" && b.Action != "" && !strings.Contains(fmt.Sprint(b), "private") {
			return got
		}
	}
	t.Fatalf("missing diagnostic %s", reason)
	return got
}

func TestReadinessProgress(t *testing.T) {
	f := sampleRound(t)
	calico := f.snapshot.Calico
	f.snapshot.Calico = workload.Component{}
	f.snapshot.DNS.Ready = false
	f.snapshot.Nodes[1].Status.Conditions[0].Status = corev1.ConditionFalse
	first := f.observe(t, "CNIMissing")
	if !first.Members[1].VMRunning || !first.Members[1].NodeRefVerified || first.Members[1].NodeReady || first.DNSReady {
		t.Fatal("conflated upstream progress")
	}
	f.snapshot.Calico = calico
	f.snapshot.DNS.ImageBlocked = true
	f.observe(t, "DNSImageUnavailable")
	f.snapshot.DNS = calico
	f.snapshot.DNSPublished = false
	f.observe(t, "DNSEndpointsMissing")
	f.snapshot.DNSPublished = true
	f.observe(t, "NodeNotReady")
	f.snapshot.Nodes[1].Status.Conditions[0].Status = corev1.ConditionTrue
	f.snapshot.Nodes[1].Spec.Taints = []corev1.Taint{{Key: cloudTaint, Effect: corev1.TaintEffectNoSchedule}}
	blocked := f.observe(t, "CloudInitializationPending")
	if blocked.Members[1].WorkerEligible || !blocked.Members[1].NodeRefVerified {
		t.Fatal("cloud initialization bypass")
	}
	f.snapshot.Nodes[1].Spec.Taints = nil
	good := f.observe(t, "")
	f.failure = errors.New("private transport detail")
	f.observe(t, "WorkloadReadFailed")
	f.failure = nil
	f.stale = true
	f.snapshot.ObservedAt = good.ObservedAt
	f.observe(t, "WorkloadReadFailed")
	f.stale = false
	f.observe(t, "")
}

func TestCloudInitializationWithoutAddress(t *testing.T) {
	f := sampleRound(t)
	n := &f.snapshot.Nodes[1]
	n.Status.Addresses = []corev1.NodeAddress{{Type: corev1.NodeHostName, Address: n.Name}}
	n.Spec.Taints = []corev1.Taint{{Key: cloudTaint, Effect: corev1.TaintEffectNoSchedule}}
	f.target.Members[1].PinnedUID = ""
	report := f.observe(t, "CloudInitializationPending")
	m := report.Members[1]
	if m.NodeRefVerified || m.WorkerEligible || m.NodeUID != "" || m.NodeName != "" {
		t.Fatal("diagnostic must not establish identity")
	}
	var identityBlocked, schedulingBlocked bool
	for _, b := range report.Blockers {
		if b.Reason == "NodeAddressMismatch" && b.Stage == "Identity" && b.Object == m.MachineName {
			identityBlocked = true
		}
		if b.Reason == "CloudInitializationPending" && b.Stage == "Scheduling" && b.Object == n.Name {
			schedulingBlocked = true
		}
	}
	if !identityBlocked || !schedulingBlocked {
		t.Fatal("missing independent identity or scheduling diagnostic")
	}
	n.Spec.Taints = nil
	if got := f.observe(t, "NodeAddressMismatch"); len(got.Blockers) != 1 {
		t.Fatal("inferred a cloud taint from a missing address")
	}
}

func TestIdentityAndSchedulingFailures(t *testing.T) {
	for reason, mutate := range map[string]func(*round){
		"NodeRefMissing":      func(f *round) { f.target.Members[1].Machine.Status.NodeRef.Name = "" },
		"VMNotRunning":        func(f *round) { f.target.Members[0].Instance.Running = false },
		"TargetIncomplete":    func(f *round) { f.target.Workers = 0 },
		"ReplicaMismatch":     func(f *round) { f.target.Workers = 3 },
		"DuplicateProviderID": func(f *round) { f.snapshot.Nodes[1].Spec.ProviderID = f.snapshot.Nodes[2].Spec.ProviderID },
		"NodeUIDChanged":      func(f *round) { f.snapshot.Nodes[2].UID = "changed" },
		"WorkerCordoned":      func(f *round) { f.snapshot.Nodes[1].Spec.Unschedulable = true },
		"WorkerTainted": func(f *round) {
			f.snapshot.Nodes[1].Spec.Taints = []corev1.Taint{{Key: "dedicated", Effect: corev1.TaintEffectNoExecute}}
		},
		"MachineSetConflict": func(f *round) { f.target.Members[0].Operation.Binding.ClusterUID = "another" },
		"CloudInitializationPending": func(f *round) {
			f.snapshot.Nodes[0].Spec.Taints = []corev1.Taint{{Key: cloudTaint, Effect: corev1.TaintEffectNoSchedule}}
		},
		"CNINotReady":      func(f *round) { f.snapshot.Calico.Desired = 2 },
		"NodeRoleMismatch": func(f *round) { f.snapshot.Nodes[0].Labels = nil },
	} {
		t.Run(reason, func(t *testing.T) { f := sampleRound(t); mutate(f); f.observe(t, reason) })
	}
}

func TestOrdinarySchedulingEvidence(t *testing.T) {
	report := sampleRound(t).observe(t, "")
	worker := report.Members[1]
	var pod corev1.Pod
	pod.Name, pod.Namespace, pod.UID = "probe", "validation", "current"
	pod.Spec.SchedulerName = corev1.DefaultSchedulerName
	pod.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodScheduled, Status: corev1.ConditionFalse}}
	if report.CheckPlacement(worker.NodeUID, pod.UID, &pod) == nil {
		t.Fatal("accepted pending pod")
	}
	pod.Spec.NodeName = worker.NodeName
	pod.Status.Conditions[0].Status = corev1.ConditionTrue
	pod.Spec.Tolerations = []corev1.Toleration{{Key: cloudTaint, Effect: corev1.TaintEffectNoSchedule}}
	if report.CheckPlacement(worker.NodeUID, pod.UID, &pod) == nil {
		t.Fatal("accepted special toleration")
	}
	pod.Spec.Tolerations = []corev1.Toleration{{Key: corev1.TaintNodeNotReady, Operator: corev1.TolerationOpExists, Effect: corev1.TaintEffectNoExecute, TolerationSeconds: new(int64(300))}}
	if report.CheckPlacement(worker.NodeUID, pod.UID, &pod) != nil {
		t.Fatal("rejected ordinary admission defaults")
	}
	if report.CheckPlacement(report.Members[2].NodeUID, pod.UID, &pod) == nil || report.CheckPlacement(worker.NodeUID, "old", &pod) == nil {
		t.Fatal("stale or wrong placement")
	}
}
