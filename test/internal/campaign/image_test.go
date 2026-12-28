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

package campaign

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/templates/addons/cni"
)

func imageExample(platform string) imageProbe {
	n := 80001
	if platform == virt {
		n += 100
	}
	r := cluster.WorkloadReport{ClusterUID: types.UID(id(n)), Version: cni.Version, Workers: 1, CNIReady: true, DNSReady: true, ObservedAt: at(2)}
	for i := range 2 {
		vm := fp(id(n + 10 + i))[:32]
		r.Members = append(r.Members, cluster.MemberStatus{MachineName: id(n + i), MachineUID: types.UID(id(n + 4 + i)), NodeUID: types.UID(id(n + 6 + i)), NodeName: "node-" + vm, ProviderID: "zstack://" + platform + "/" + vm, ControlPlane: i == 0, WorkerEligible: i == 1, NodeReady: true, VMRunning: true, NodeRefVerified: true})
	}
	a := dnsSnapshot{At: at(1), Done: at(3), DeploymentUID: id(n + 1), SpecDigest: fp("original"), Generation: 1, ObservedGeneration: 1, Desired: 2, ReadyReplicas: 2, AvailableReplicas: 2, UpdatedReplicas: 2, EndpointCount: 2, Report: r}
	b := blockedRollout{dnsSnapshot: a, ReplicaSetUID: id(n + 2), ReplicaSetOwnerUID: a.DeploymentUID, PodUID: id(n + 3), PodOwnerUID: id(n + 2), PodReady: corev1.PodCondition{Type: corev1.PodReady, Status: corev1.ConditionFalse, Reason: "ContainersNotReady", LastTransitionTime: metav1.NewTime(at(4))}, WaitingReason: "ErrImageNeverPull", PullPolicy: "Never", TestImage: "registry.invalid/capz-" + fp("probe")[:32] + ":missing", MaxUnavailable: zero(), MaxSurge: 1}
	b.At, b.Report.ObservedAt, b.Done = at(4), at(5), at(6)
	b.Generation, b.ObservedGeneration, b.UpdatedReplicas = 2, 2, 1
	b.Report.DNSReady = false
	b.SpecDigest = fp("blocked")
	b.Report.Blockers = []cluster.Blocker{{Object: "kube-system/coredns", Stage: imageKey, Reason: "DNSImageUnavailable", Action: "核对 CoreDNS 镜像版本及各调度节点的离线 CRI 预载"}}
	c := a
	c.At, c.Report.ObservedAt, c.Done = at(7), at(8), at(9)
	c.Generation, c.ObservedGeneration = 3, 3
	return imageProbe{SourceDigest: fp("dns-" + platform), Before: a, Blocked: b, Recovered: c}
}

func TestImageRecovery(t *testing.T) {
	for name, mutate := range map[string]func(*imageProbe){
		"stale deployment":    func(q *imageProbe) { q.Blocked.ObservedGeneration-- },
		"unknown policy":      func(q *imageProbe) { q.Blocked.MaxUnavailable = nil },
		"wrong replica set":   func(q *imageProbe) { q.Blocked.PodOwnerUID = id(33) },
		"substitute pod":      func(q *imageProbe) { q.Blocked.PodUID = q.Blocked.ReplicaSetUID },
		"unrelated failure":   func(q *imageProbe) { q.Blocked.WaitingReason = "CrashLoopBackOff" },
		"network dependency":  func(q *imageProbe) { q.Blocked.PullPolicy = "Always" },
		"incomplete recovery": func(q *imageProbe) { q.Recovered.Report.DNSReady = false },
		"stale observation":   func(q *imageProbe) { q.Blocked.Report.ObservedAt = q.Before.Report.ObservedAt },
		"missing remedy":      func(q *imageProbe) { q.Blocked.Report.Blockers[0].Action = "" },
		"identity drift":      func(q *imageProbe) { q.Recovered.Report.ClusterUID = types.UID(id(99)) },
		"excess ready":        func(q *imageProbe) { q.Blocked.AvailableReplicas++ },
		"partial endpoints":   func(q *imageProbe) { q.Blocked.EndpointCount-- },
		"empty name":          func(q *imageProbe) { q.Before.Report.Members[0].MachineName = "" },
		"repeated name":       func(q *imageProbe) { q.Before.Report.Members[0].MachineName = q.Before.Report.Members[1].MachineName },
		"stale pod":           func(q *imageProbe) { q.Blocked.PodReady.LastTransitionTime = metav1.NewTime(at(1)) },
		"private reason":      func(q *imageProbe) { q.Blocked.PodReady.Reason = "untrusted" },
		"outage":              func(q *imageProbe) { q.Blocked.AvailableReplicas-- },
		"unrestored template": func(q *imageProbe) { q.Recovered.SpecDigest = fp("other") },
	} {
		q := imageExample(cloud)
		mutate(&q)
		if q.validFor(cloud, &history{seen: map[string]bool{}}) {
			t.Error(name)
		}
	}
}
