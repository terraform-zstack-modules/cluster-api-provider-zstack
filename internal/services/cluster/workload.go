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
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/workload"
)

// WorkloadTarget is assembled for each round from the current desired state,
// direct CAPI reads, protected identities and fresh exact platform lookups.
type WorkloadTarget struct {
	Owner          *clusterv1.Cluster
	Infrastructure *infrav1.ZStackCluster
	Version        string
	Workers        int
	Members        []identity.NodeEvidence
}

type WorkloadSource interface {
	Readiness(context.Context, *clusterv1.Cluster, *infrav1.ZStackCluster) (workload.Snapshot, error)
}

var _ WorkloadSource = workload.Reader{}

type Blocker struct {
	Object, Stage, Reason, Action string
}

type MemberStatus struct {
	MachineName, NodeName, ProviderID                                   string
	MachineUID, NodeUID                                                 types.UID
	ControlPlane, VMRunning, NodeRefVerified, NodeReady, WorkerEligible bool
}

// WorkloadReport contains prerequisites, not the outcome of a network probe.
// A zero report, or a failure in a new round, cannot authorize a probe.
type WorkloadReport struct {
	ClusterUID         types.UID
	Version            string
	ObservedAt         time.Time
	Workers            int
	Members            []MemberStatus
	CNIReady, DNSReady bool
	Blockers           []Blocker
}

func (r WorkloadReport) CanProbe() bool {
	return r.ClusterUID != "" && !r.ObservedAt.IsZero() && r.CNIReady && r.DNSReady && len(r.Blockers) == 0 && r.Workers > 0 && len(r.Members) == r.Workers+1
}

const (
	workloadObject = "Cluster"
	networkStage   = "Network"
	identityStage  = "Identity"
	scheduling     = "Scheduling"
	verifyOwner    = "核对原机器绑定、VM UUID、providerID 和 CAPI NodeRef，冲突解除前停止接管"
	verifyTarget   = "重新核对当前集群、版本、受保护绑定和期望副本"
)

func (r *WorkloadReport) block(object, stage, reason, action string) {
	r.Blockers = append(r.Blockers, Blocker{Object: object, Stage: stage, Reason: reason, Action: action})
}

// ObserveWorkload always relists. Never merge partial data with a previous
// successful round or wait for Node Ready before reporting a missing CNI.
func ObserveWorkload(ctx context.Context, source WorkloadSource, t WorkloadTarget) WorkloadReport {
	r := WorkloadReport{Version: t.Version, Workers: t.Workers}
	if t.Owner == nil || t.Infrastructure == nil || t.Owner.UID == "" || t.Workers < 1 || t.Version == "" || source == nil {
		r.block(workloadObject, "Inventory", "TargetIncomplete", verifyTarget)
		return r
	}
	r.ClusterUID = t.Owner.UID
	binding, found, err := ReadBinding(t.Infrastructure, r.ClusterUID)
	if err != nil || !found || binding.Key.Scope.Namespace != t.Owner.Namespace || binding.Endpoint != t.Owner.Spec.ControlPlaneEndpoint {
		r.block(workloadObject, identityStage, "ClusterBindingMismatch", verifyTarget)
		return r
	}
	started := time.Now()
	snap, err := source.Readiness(ctx, t.Owner, t.Infrastructure)
	if err != nil || ctx.Err() != nil || snap.ClusterUID != r.ClusterUID || snap.ObservedAt.Before(started) || snap.ObservedAt.After(time.Now()) {
		r.block(workloadObject, "Observation", "WorkloadReadFailed", "核对当前授权、KCP 访问材料、端点证书和只读权限后重新采集")
		return r
	}
	r.ObservedAt = snap.ObservedAt
	r.components(snap)
	r.members(t, binding.Key.Scope, snap.Nodes)
	return r
}

func (r *WorkloadReport) components(s workload.Snapshot) {
	plugin := "kube-system/calico-node"
	if s.Calico.Installed && (!s.Controllers.Installed || !s.Controllers.Ready) {
		plugin = "kube-system/calico-kube-controllers"
	}
	const dns = "kube-system/coredns"
	switch {
	case !s.Calico.Installed || !s.Controllers.Installed:
		r.block(plugin, networkStage, "CNIMissing", "业务 API 可达后从已核验的离线目录安装 Calico，不等待节点 Ready")
	case !s.Calico.Ready || !s.Controllers.Ready || int(s.Calico.Desired) != len(s.Nodes):
		r.block(plugin, networkStage, "CNINotReady", "核对 Calico 当前代次、各节点覆盖、预载镜像及 VXLAN 路由与 MTU")
	default:
		r.CNIReady = true
	}
	switch {
	case !s.DNS.Installed:
		r.block(dns, networkStage, "DNSMissing", "核对 kubeadm 的 CoreDNS 部署")
	case s.DNS.ImageBlocked:
		r.block(dns, "Image", "DNSImageUnavailable", "核对 CoreDNS 镜像版本及各调度节点的离线 CRI 预载")
	case !s.DNS.Ready:
		r.block(dns, networkStage, "DNSNotReady", "检查 CoreDNS 部署代次、可用副本及 CNI")
	case !s.DNSPublished:
		r.block("kube-system/kube-dns", networkStage, "DNSEndpointsMissing", "检查 kube-dns 服务选择器及 EndpointSlice 就绪地址")
	default:
		r.DNSReady = true
	}
}

func (r *WorkloadReport) members(t WorkloadTarget, scope c.Scope, nodes []corev1.Node) {
	seenNodes := map[types.UID]bool{}
	seenMachines := map[types.UID]bool{}
	controls := 0
	for _, e := range t.Members {
		m := e.Machine
		if m == nil || m.Name == "" || m.UID == "" || seenMachines[m.UID] || e.Operation.Binding.ClusterUID != string(r.ClusterUID) ||
			e.Operation.Binding.Scope != scope || m.Spec.ClusterName != t.Owner.Name || m.Spec.Version != r.Version {
			r.block(workloadObject, identityStage, "MachineSetConflict", verifyTarget)
			continue
		}
		seenMachines[m.UID] = true
		_, control := m.Labels[clusterv1.MachineControlPlaneLabel]
		if control {
			controls++
		}
		member := MemberStatus{MachineName: m.Name, MachineUID: m.UID, ControlPlane: control}
		r.inspectMember(&member, e, nodes)
		if member.NodeUID != "" && seenNodes[member.NodeUID] {
			r.block(m.Name, identityStage, "DuplicateNodeUID", verifyOwner)
		}
		seenNodes[member.NodeUID] = true
		r.Members = append(r.Members, member)
	}
	if controls != 1 || len(r.Members) != r.Workers+1 || len(nodes) != len(r.Members) {
		r.block(workloadObject, "Inventory", "ReplicaMismatch", verifyTarget)
	}
	slices.SortFunc(r.Members, func(a, b MemberStatus) int { return strings.Compare(a.MachineName, b.MachineName) })
}

func (r *WorkloadReport) inspectMember(m *MemberStatus, e identity.NodeEvidence, nodes []corev1.Node) {
	m.VMRunning = e.Instance.Running && e.Instance.Protected && e.Instance.State == c.Present && e.Instance.Binding == e.Operation.Binding
	if !m.VMRunning {
		r.block(m.MachineName, "Instance", "VMNotRunning", "按受保护绑定回查原实例运行状态，禁止按名称新建")
	}
	uid, reason := e.Verify(nodes)
	if reason != identity.VerifiedNode {
		r.block(m.MachineName, identityStage, reason, verifyOwner)
		// With an external cloud provider the kubelet can publish only a
		// hostname until initialization. Report the actual taint separately,
		// without binding this Node or granting scheduling eligibility.
		if reason == "NodeAddressMismatch" {
			for i := range nodes {
				n := &nodes[i]
				if n.Name == e.Machine.Status.NodeRef.Name && n.Spec.ProviderID == e.InfrastructureID {
					r.cloudPending(n)
					break
				}
			}
		}
		return
	}
	if e.PinnedUID == "" {
		r.block(m.MachineName, identityStage, "NodeUIDNotPinned", verifyOwner)
		return
	}
	m.NodeRefVerified = true
	m.NodeUID = uid
	m.NodeName = e.Machine.Status.NodeRef.Name
	m.ProviderID = e.InfrastructureID
	for i := range nodes {
		n := &nodes[i]
		if n.UID == uid && n.Name == m.NodeName {
			r.node(m, n)
			return
		}
	}
}

func (r *WorkloadReport) node(m *MemberStatus, n *corev1.Node) {
	ready, unavailable := false, false
	for _, condition := range n.Status.Conditions {
		switch condition.Type {
		case corev1.NodeReady:
			ready = condition.Status == corev1.ConditionTrue
		case corev1.NodeNetworkUnavailable:
			unavailable = condition.Status != corev1.ConditionFalse
		}
	}
	m.NodeReady = ready && !unavailable
	if !m.NodeReady {
		r.block(n.Name, "Node", "NodeNotReady", "检查 kubelet、容器运行时及当前节点的 CNI 初始化")
	}
	if n.Status.NodeInfo.KubeletVersion != r.Version {
		r.block(n.Name, "Node", "KubeletVersionMismatch", verifyTarget)
	}
	_, control := n.Labels["node-role.kubernetes.io/control-plane"]
	if control != m.ControlPlane {
		r.block(n.Name, identityStage, "NodeRoleMismatch", verifyOwner)
		return
	}
	m.WorkerEligible = !m.ControlPlane && m.VMRunning && m.NodeReady && !n.Spec.Unschedulable
	if !m.ControlPlane && n.Spec.Unschedulable {
		r.block(n.Name, scheduling, "WorkerCordoned", "核对维护或排空状态，再按上游流程恢复调度")
	}
	if r.cloudPending(n) {
		m.WorkerEligible = false
	}
	for _, taint := range n.Spec.Taints {
		if taint.Key != uninitialized && !m.ControlPlane && (taint.Effect == corev1.TaintEffectNoSchedule || taint.Effect == corev1.TaintEffectNoExecute) {
			m.WorkerEligible = false
			r.block(n.Name, scheduling, "WorkerTainted", "核对工作节点污点及压力来源，恢复普通调度，不添加特殊容忍")
		}
	}
}

const uninitialized = "node.cloudprovider.kubernetes.io/uninitialized"

func (r *WorkloadReport) cloudPending(n *corev1.Node) bool {
	for _, taint := range n.Spec.Taints {
		if taint.Key == uninitialized {
			r.block(n.Name, scheduling, "CloudInitializationPending", "核对 kubelet 云初始化配置和镜像，无外部 CCM 时按上游流程替换，禁止手工移除污点")
			return true
		}
	}
	return false
}

// CheckPlacement validates a fresh ordinary Pod observation supplied by the
// authorized probe runner. Eligibility alone does not establish scheduling.
func (r WorkloadReport) CheckPlacement(nodeUID, podUID types.UID, pod *corev1.Pod) *Blocker {
	object := "Pod"
	if pod != nil {
		object = pod.Namespace + "/" + pod.Name
	}
	failed := &Blocker{Object: object, Stage: scheduling, Reason: "PodNotScheduled", Action: "检查默认调度器、工作节点资源和调度事件，再用普通 Pod 验证"}
	if !r.CanProbe() || pod == nil || podUID == "" || pod.UID != podUID || pod.DeletionTimestamp != nil || pod.Spec.HostNetwork || pod.Spec.SchedulerName != corev1.DefaultSchedulerName {
		return failed
	}
	for _, tol := range pod.Spec.Tolerations {
		if tol.Effect != corev1.TaintEffectNoExecute || tol.Operator != corev1.TolerationOpExists ||
			(tol.Key != corev1.TaintNodeNotReady && tol.Key != corev1.TaintNodeUnreachable) || tol.TolerationSeconds == nil || *tol.TolerationSeconds != 300 {
			failed.Reason = "SpecialToleration"
			return failed
		}
	}
	placed := slices.ContainsFunc(r.Members, func(m MemberStatus) bool {
		return m.WorkerEligible && m.NodeUID == nodeUID && m.NodeName == pod.Spec.NodeName
	})
	scheduled := slices.ContainsFunc(pod.Status.Conditions, func(c corev1.PodCondition) bool {
		return c.Type == corev1.PodScheduled && c.Status == corev1.ConditionTrue
	})
	if !placed || !scheduled {
		return failed
	}
	return nil
}
