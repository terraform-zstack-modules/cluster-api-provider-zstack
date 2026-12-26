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
	"context"
	"errors"
	"maps"
	"slices"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	kcp "sigs.k8s.io/cluster-api/api/controlplane/kubeadm/v1beta2"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
)

const (
	accessStage   = "Authorization"
	identityStage = "Identity"
	checkAccess   = "核对登记有效期、连接身份、管理集群 RBAC 与项目权限"
	checkIdentity = "核对原 Cluster、Machine、实例和 Node UID 绑定，排除重复归属"
	checkReplicas = "核对当前代次、副本、控制器事件与引导进度后重新读取"
)

type observer struct {
	api      client.Reader
	store    registration.Store
	sessions cluster.Sessions
	source   cluster.WorkloadSource
}

type snapshot struct {
	owner     capi.Cluster
	infra     infra.ZStackCluster
	control   kcp.KubeadmControlPlane
	pool      capi.MachineDeployment
	links     []link
	revisions map[types.UID]string
}

type link struct {
	machine *capi.Machine
	vm      *infra.ZStackMachine
}

func (s *snapshot) remember(o client.Object) bool {
	if o.GetUID() == "" || o.GetDeletionTimestamp() != nil || o.GetResourceVersion() == "" {
		return false
	}
	if _, paused := o.GetAnnotations()[capi.PausedAnnotation]; paused {
		return false
	}
	if _, managed := o.GetAnnotations()[capi.ManagedByAnnotation]; managed {
		return false
	}
	s.revisions[o.GetUID()] = o.GetResourceVersion()
	return true
}

func (s *snapshot) owned(o client.Object) bool {
	if !s.remember(o) || o.GetAnnotations()[clusterKey] != string(s.owner.UID) ||
		o.GetAnnotations()[requestKey] != s.owner.Annotations[requestKey] {
		return false
	}
	for _, ref := range o.GetOwnerReferences() {
		if ref.Kind == clusterKind && ref.UID == s.owner.UID && ref.Name == s.owner.Name && ref.APIVersion == capi.GroupVersion.String() {
			return true
		}
	}
	return false
}

func (r observer) list(ctx context.Context, g ViewGrant) (*snapshot, error) {
	s := &snapshot{revisions: map[types.UID]string{}}
	key := client.ObjectKey{Namespace: g.Namespace, Name: g.Name}
	if r.api.Get(ctx, key, &s.owner) != nil || s.owner.UID != g.ClusterUID || !s.remember(&s.owner) ||
		s.owner.Annotations[requestKey] == "" || s.owner.Spec.Paused != nil && *s.owner.Spec.Paused {
		return nil, denied
	}
	if r.api.Get(ctx, key, &s.infra) != nil || s.infra.UID != g.InfrastructureUID || !s.owned(&s.infra) {
		return nil, denied
	}
	key.Name = g.Name + "-cp"
	if s.owner.Spec.ControlPlaneRef.Name != key.Name || r.api.Get(ctx, key, &s.control) != nil || !s.owned(&s.control) {
		return nil, ErrObservation
	}
	key.Name = g.Name + "-workers"
	if r.api.Get(ctx, key, &s.pool) != nil || !s.owned(&s.pool) || s.pool.Spec.ClusterName != g.Name ||
		s.pool.Spec.Template.Spec.ClusterName != g.Name || s.control.Spec.Version != s.pool.Spec.Template.Spec.Version {
		return nil, ErrObservation
	}
	var machines capi.MachineList
	if r.api.List(ctx, &machines, client.InNamespace(g.Namespace)) != nil || machines.Continue != "" {
		return nil, ErrObservation
	}
	for i := range machines.Items {
		m := &machines.Items[i]
		if m.Spec.ClusterName != g.Name {
			continue
		}
		if !s.remember(m) || !r.parent(ctx, s, m) {
			return nil, ErrObservation
		}
		v := &infra.ZStackMachine{}
		key.Name = m.Spec.InfrastructureRef.Name
		if key.Name == "" || r.api.Get(ctx, key, v) != nil || !s.remember(v) || !metav1.IsControlledBy(v, m) {
			return nil, ErrObservation
		}
		s.links = append(s.links, link{machine: m, vm: v})
	}
	return s, nil
}

func (r observer) parent(ctx context.Context, s *snapshot, m *capi.Machine) bool {
	ref := metav1.GetControllerOf(m)
	if ref == nil {
		return false
	}
	if _, cp := m.Labels[capi.MachineControlPlaneLabel]; cp {
		return ref.UID == s.control.UID && ref.Kind == kcpKind && ref.Name == s.control.Name
	}
	var set capi.MachineSet
	key := client.ObjectKey{Namespace: m.Namespace, Name: ref.Name}
	return ref.Kind == "MachineSet" && r.api.Get(ctx, key, &set) == nil && s.remember(&set) && set.UID == ref.UID &&
		set.Spec.ClusterName == s.owner.Name && metav1.IsControlledBy(&set, &s.pool)
}

func counts(desired, actual *int32, generation, observed int64) Replicas {
	r := Replicas{Generation: generation}
	if desired != nil {
		r.Desired = int64(*desired)
	}
	if actual != nil {
		r.Actual = new(int64(*actual))
	}
	if observed > 0 {
		r.ObservedGeneration = &observed
	}
	return r
}

func (s *Status) capacity(o *snapshot) {
	cp, md := &o.control, &o.pool
	s.ControlPlane = counts(cp.Spec.Replicas, cp.Status.Replicas, cp.Generation, cp.Status.ObservedGeneration)
	s.Workers = counts(md.Spec.Replicas, md.Status.Replicas, md.Generation, md.Status.ObservedGeneration)
	for _, item := range []struct {
		name  string
		data  Replicas
		ready *int32
	}{
		{cp.Name, s.ControlPlane, cp.Status.ReadyReplicas}, {md.Name, s.Workers, md.Status.ReadyReplicas},
	} {
		v := item.data
		if v.Desired < 1 || v.Actual == nil || *v.Actual != v.Desired || item.ready == nil || int64(*item.ready) != v.Desired ||
			v.ObservedGeneration == nil || *v.ObservedGeneration != v.Generation || item.name == cp.Name && v.Desired != 1 {
			s.block(item.name, "Replicas", "ReplicasPending", checkReplicas)
		}
	}
}

// Never quote a condition message, unknown reason, Secret, SDK error or task body.
func (s *Status) condition(object string, generation int64, conditions []metav1.Condition) {
	ready := meta.FindStatusCondition(conditions, capi.ReadyCondition)
	switch {
	case ready == nil || ready.ObservedGeneration != generation:
		s.block(object, "Observation", "ConditionStale", checkReplicas)
	case ready.Status == metav1.ConditionTrue:
		return
	case ready.Reason == "WaitingForBootstrap":
		s.block(object, "Bootstrap", "WaitingForBootstrap", "核对 CABPK 引导引用、控制平面与加入状态，禁止导出引导正文")
	case ready.Reason == "ImageUnavailable" || ready.Reason == "ImageNotFound":
		s.block(object, "Image", "ImageUnavailable", "核对版本、镜像 ID、导入摘要与项目可见性")
	case ready.Reason == "AccessDenied" || ready.Reason == "PermissionDenied" || ready.Reason == "CredentialExpired":
		s.block(object, accessStage, "PermissionDenied", checkAccess)
	case ready.Reason == "BindingConflict" || ready.Reason == "UnknownOwner":
		s.block(object, identityStage, "IdentityConflict", checkIdentity)
	case ready.Reason == "NetworkPreflightFailed" || ready.Reason == "NetworkUnsupported":
		s.block(object, "Network", "NetworkPreflightFailed", "核对项目网络、独占预留及路由")
	default:
		s.block(object, "Provisioning", "ProvisioningPending", checkReplicas)
	}
}

func (r observer) observe(ctx context.Context, g ViewGrant) (Status, error) {
	before, err := r.list(ctx, g)
	if err != nil {
		return Status{}, err
	}
	s := Status{ClusterUID: g.ClusterUID, Generation: before.owner.Generation}
	s.condition(before.infra.Name, before.infra.Generation, before.infra.Status.Conditions)
	s.capacity(before)
	if before.owner.Status.ObservedGeneration != before.owner.Generation {
		s.block(g.Name, "Observation", "ClusterGenerationPending", checkReplicas)
	}
	scoped, err := r.store.CheckCluster(ctx, &before.owner, &before.infra)
	if err != nil {
		s.block(g.Name, accessStage, "RegistrationRejected", checkAccess)
		return s, nil
	}
	target := cluster.WorkloadTarget{Owner: &before.owner, Infrastructure: &before.infra,
		Version: before.control.Spec.Version, Workers: int(s.Workers.Desired)}
	for _, l := range before.links {
		if l.machine.Status.ObservedGeneration != l.machine.Generation {
			s.block(l.machine.Name, "Observation", "MachineGenerationPending", checkReplicas)
		}
		s.condition(l.vm.Name, l.vm.Generation, l.vm.Status.Conditions)
		if e, ok := r.machine(scoped, before, l, &s); ok {
			target.Members = append(target.Members, e)
		}
	}
	s.Report = cluster.ObserveWorkload(scoped, r.source, target)
	after, err := r.list(ctx, g)
	if err != nil || !maps.Equal(before.revisions, after.revisions) || ctx.Err() != nil {
		return Status{}, ErrObservation
	}
	if s.Report.CanProbe() && r.store.AuthorizeWorkload(scoped, &after.owner, &after.infra) != nil {
		return Status{}, denied
	}
	return s, nil
}

func (r observer) machine(ctx context.Context, b *snapshot, l link, s *Status) (identity.NodeEvidence, bool) {
	m, v := l.machine, l.vm
	e := identity.NodeEvidence{Machine: m, InfrastructureID: v.Spec.ProviderID, PinnedUID: types.UID(v.Annotations[infra.NodeUIDAnnotation])}
	op := Progress{Machine: m.Name, Generation: v.Generation, Phase: "Waiting"}
	defer func() { s.Operations = append(s.Operations, op) }()
	scoped, err := r.store.CheckMachine(ctx, &b.owner, &b.infra, m, v)
	if err != nil {
		s.block(v.Name, "Image", "MachineProfileMismatch", "核对登记的角色规格、镜像版本、网络和机器引用")
		return e, false
	}
	binding, found, err := cluster.ReadBinding(&b.infra, b.owner.UID)
	if err != nil || !found {
		s.block(v.Name, identityStage, "BindingUnavailable", checkIdentity)
		return e, false
	}
	store := identity.BindingStore{Reader: r.api, Authorize: r.store.Authorize}
	e.Operation, err = store.Read(scoped, identity.BindingTarget{Key: client.ObjectKeyFromObject(v), InfrastructureUID: v.UID,
		MachineUID: m.UID, ClusterUID: b.owner.UID, Scope: binding.Key.Scope})
	if err != nil {
		s.block(v.Name, identityStage, "MachineBindingUnavailable", checkIdentity)
		return e, false
	}
	op.OperationID = e.Operation.ID
	op.Key = fingerprint([]string{string(s.ClusterUID), op.OperationID})
	receipt := v.Status.Operation
	if receipt != nil && receipt.ID == op.OperationID && receipt.Type == "Create" &&
		slices.Contains([]string{"Uncertain", "Polling", "Verifying", "Rejected", "Confirmed", "Blocked"}, receipt.Phase) {
		op.Phase = receipt.Phase
	}
	if op.Phase != "Confirmed" {
		s.block(v.Name, "Instance", "VMUnconfirmed", checkReplicas)
	}
	scope := binding.Key.Scope
	req := identity.Request{Namespace: scope.Namespace, Platform: scope.Platform, Project: scope.Project, NetworkID: v.Spec.NetworkID,
		ConnectionSecret: client.ObjectKey{Namespace: v.Namespace, Name: b.infra.Spec.ConnectionSecret}, Bound: &scope}
	var verified bool
	err = r.sessions.WithSession(scoped, req, func(ctx context.Context, api c.Compute) {
		items, reason := api.LookupVM(ctx, e.Operation.Binding)
		if reason == c.NoFailure && len(items) == 1 && items[0].Binding == e.Operation.Binding && items[0].Protected {
			e.Instance = items[0]
			verified = true
		}
	})
	if errors.Is(err, identity.ErrCredentialExpired) || errors.Is(err, identity.ErrPermissionDenied) || errors.Is(err, identity.ErrAccessDenied) {
		s.block(v.Name, accessStage, "PermissionDenied", checkAccess)
	} else if err != nil || !verified {
		s.block(v.Name, identityStage, "VMReadFailed", checkIdentity)
	}
	return e, err == nil && verified
}
