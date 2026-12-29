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
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/templates/addons/cni"
)

// DNS image failures come from the workload reader, not the infrastructure Ready condition.
type imageProbe struct {
	SourceDigest      string
	Before, Recovered dnsSnapshot
	Blocked           blockedRollout
}
type dnsSnapshot struct {
	At, Done                                                                  time.Time
	DeploymentUID, SpecDigest                                                 string
	Generation, ObservedGeneration                                            int64
	Desired, ReadyReplicas, AvailableReplicas, UpdatedReplicas, EndpointCount int
	Report                                                                    cluster.WorkloadReport
}
type blockedRollout struct {
	dnsSnapshot
	ReplicaSetUID, ReplicaSetOwnerUID, PodUID, PodOwnerUID string
	PodReady                                               corev1.PodCondition
	WaitingReason, PullPolicy, TestImage                   string
	MaxUnavailable                                         *int
	MaxSurge                                               int
}

func (x dnsSnapshot) matches(base dnsSnapshot, step int64) bool {
	r := x.Report
	return x.DeploymentUID == base.DeploymentUID && x.Generation == base.Generation+step &&
		x.ObservedGeneration == x.Generation && x.Desired == base.Desired && x.ReadyReplicas == x.Desired &&
		x.AvailableReplicas == x.Desired && x.EndpointCount == x.Desired && times(x.At, r.ObservedAt, x.Done) &&
		r.ClusterUID == base.Report.ClusterUID && r.Version == cni.Version && r.Workers == 1 && r.CNIReady &&
		slices.Equal(r.Members, base.Report.Members)
}

func (x dnsSnapshot) healthy() bool {
	return x.Report.CanProbe() && x.UpdatedReplicas == x.Desired
}

func (b blockedRollout) failure() bool {
	const prefixImage = "registry.invalid/capz-"
	const suffixImage = ":missing"
	ident := strings.TrimSuffix(strings.TrimPrefix(b.TestImage, prefixImage), suffixImage)
	expected := cluster.Blocker{Object: "kube-system/coredns", Stage: "Image", Reason: "DNSImageUnavailable", Action: "核对 CoreDNS 镜像版本及各调度节点的离线 CRI 预载"}
	return b.MaxUnavailable != nil && *b.MaxUnavailable == 0 && b.MaxSurge == 1 &&
		b.ReplicaSetOwnerUID == b.DeploymentUID && b.PodOwnerUID == b.ReplicaSetUID &&
		b.PullPolicy == "Never" && valid(ident, compact) && b.TestImage == prefixImage+ident+suffixImage &&
		b.PodReady.Type == corev1.PodReady && b.PodReady.Status == corev1.ConditionFalse && b.PodReady.Message == "" &&
		b.PodReady.Reason == "ContainersNotReady" && b.PodReady.LastProbeTime.IsZero() &&
		b.WaitingReason == "ErrImageNeverPull" && b.UpdatedReplicas == 1 && !b.Report.DNSReady &&
		len(b.Report.Blockers) == 1 && b.Report.Blockers[0] == expected
}
func (p imageProbe) validFor(platform string, h *history) bool {
	a, b, c := p.Before, p.Blocked, p.Recovered
	if !uniqueHashes(p.SourceDigest, a.SpecDigest, b.SpecDigest) || !h.fresh(p.SourceDigest) ||
		a.SpecDigest != c.SpecDigest || a.Generation <= 0 || a.Desired <= 0 ||
		!a.matches(a, 0) || !b.matches(a, 1) || !c.matches(a, 2) || !times(a.Done, b.At, b.Done, c.At) ||
		!times(a.Done.Truncate(time.Second).Add(-time.Second), b.PodReady.LastTransitionTime.Time, b.Done) ||
		!a.healthy() || !b.failure() || !c.healthy() {
		return false
	}
	for _, id := range []string{a.DeploymentUID, b.ReplicaSetUID, b.PodUID, string(a.Report.ClusterUID)} {
		if !valid(id, guid) || !h.fresh(id) {
			return false
		}
	}
	return a.validMembers(platform, h)
}

func (a dnsSnapshot) validMembers(platform string, h *history) bool {
	members := a.Report.Members
	if len(members) != 2 || members[0].MachineName >= members[1].MachineName || members[0].ControlPlane == members[1].ControlPlane {
		return false
	}
	for _, m := range members {
		vm := strings.TrimPrefix(m.NodeName, "node-")
		if len(validation.IsDNS1123Subdomain(m.MachineName)) != 0 || !valid(vm, compact) || m.NodeName != "node-"+vm || m.ProviderID != "zstack://"+platform+"/"+vm ||
			!valid(string(m.MachineUID), guid) || !valid(string(m.NodeUID), guid) || !h.fresh(string(m.MachineUID), string(m.NodeUID), vm) ||
			!m.VMRunning || !m.NodeRefVerified || !m.NodeReady || m.WorkerEligible == m.ControlPlane {
			return false
		}
	}
	return true
}
