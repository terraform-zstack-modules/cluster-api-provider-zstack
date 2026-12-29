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
	"slices"
	"strings"
	"time"

	auth "k8s.io/api/authentication/v1"
	autoscaling "k8s.io/api/autoscaling/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
)

// ResizeGrant is the trusted operator's current authorization for exactly one
// management cluster, namespace, Cluster and worker pool. WorkerCapacity includes
// existing slots. It must come from the platform, never the resize request.
type ResizeGrant struct {
	Namespace         string    `json:"namespace"`
	Name              string    `json:"name"`
	ClusterUID        types.UID `json:"clusterUID"`
	InfrastructureUID types.UID `json:"infrastructureUID"`
	PoolUID           types.UID `json:"poolUID"`
	Principal         string    `json:"principal"`
	PrincipalUID      string    `json:"principalUID"`
	WorkerCapacity    int32     `json:"workerCapacity"`
	ValidUntil        time.Time `json:"validUntil"`
}

type ResizeRequest struct {
	PoolUID         types.UID `json:"poolUID"`
	ResourceVersion string    `json:"resourceVersion"`
	Replicas        int32     `json:"replicas"`
}

// PoolStatus reports management observations only. Even a converged pool
// requires a fresh workload observation and probe before business readiness.
type PoolStatus struct {
	ObservedAt                   time.Time
	ClusterUID, PoolUID          types.UID
	Pool, ResourceVersion, Phase string
	Workers                      Replicas
	Ready                        *int32
	Deleting                     []DrainStatus
}

type DrainStatus struct {
	Machine        string
	MachineUID     types.UID
	Reason, Action string
}

const (
	poolConverged = "Converged"
	draining      = "Draining"
	drainBlocked  = "DrainBlocked"
	pdbBlocked    = "PodDisruptionBudgetBlocked"
)

var (
	errResizeConflict = &FieldError{"resourceVersion", "ResizeConflict"}
	errResizeUnknown  = errors.New("ResizeOutcomeUnknown")
)

func (g ResizeGrant) authorized(ctx context.Context, api client.Client) bool {
	if api == nil || len(validation.IsDNS1123Label(g.Namespace)) != 0 || len(validation.IsDNS1123Label(g.Name)) != 0 ||
		g.ClusterUID == "" || g.InfrastructureUID == "" || g.PoolUID == "" || g.PrincipalUID == "" ||
		!strings.HasPrefix(g.Principal, "system:serviceaccount:"+g.Namespace+":") || g.WorkerCapacity < 1 || !time.Now().Before(g.ValidUntil) {
		return false
	}
	rev := &auth.SelfSubjectReview{}
	return api.Create(ctx, rev) == nil && rev.Status.UserInfo.Username == g.Principal && rev.Status.UserInfo.UID == g.PrincipalUID &&
		time.Now().Before(g.ValidUntil)
}

// Read named parents directly. The full delivery status reader intentionally
// rejects deleting Machines, whereas a resize must keep observing them.
func (g ResizeGrant) target(ctx context.Context, api client.Reader) (*capi.MachineDeployment, error) {
	s := snapshot{revisions: map[types.UID]string{}}
	key := client.ObjectKey{Namespace: g.Namespace, Name: g.Name}
	if api.Get(ctx, key, &s.owner) != nil || !s.remember(&s.owner) || s.owner.UID != g.ClusterUID ||
		s.owner.Annotations[requestKey] == "" || s.owner.Spec.Paused != nil && *s.owner.Spec.Paused {
		return nil, denied
	}
	ref := s.owner.Spec.InfrastructureRef
	if ref.Kind != infraKind || ref.Name != g.Name || ref.APIGroup != infra.GroupVersion.Group ||
		api.Get(ctx, key, &s.infra) != nil || s.infra.UID != g.InfrastructureUID || !s.owned(&s.infra) {
		return nil, denied
	}
	key.Name += "-workers"
	md := &s.pool
	if api.Get(ctx, key, md) != nil || md.UID != g.PoolUID || !s.owned(md) || md.Spec.Replicas == nil ||
		md.Spec.ClusterName != g.Name || md.Spec.Template.Spec.ClusterName != g.Name ||
		md.Spec.Paused != nil && *md.Spec.Paused {
		return nil, denied
	}
	return md, nil
}

func drainStatus(m *capi.Machine) DrainStatus {
	d := DrainStatus{Machine: m.Name, MachineUID: m.UID, Reason: "DeletionPending", Action: "等待上游处理删除，检查当前 Machine 条件"}
	c := meta.FindStatusCondition(m.Status.Conditions, capi.MachineDeletingCondition)
	if c == nil || c.ObservedGeneration != m.Generation || c.Status != metav1.ConditionTrue {
		return d
	}
	switch c.Reason {
	case capi.MachineDeletingDrainingNodeReason:
		d.Reason, d.Action = draining, "检查节点上的 Pod 和驱逐限制，等待 CAPI 继续排空"
		// Same signal as the pinned CAPI MachineDeployment controller. Never
		// expose the free-form condition message or infer a PDB from a delay.
		if strings.Contains(strings.ToLower(c.Message), "cannot evict pod as it would violate the pod's disruption budget.") {
			d.Reason, d.Action = pdbBlocked, "恢复受保护工作负载的健康副本或经授权调整 PDB，等待上游重试驱逐，禁止强删"
		}
	case capi.MachineDeletingWaitingForVolumeDetachReason:
		d.Reason, d.Action = c.Reason, "等待卷卸载，检查存储状态"
	case capi.MachineDeletingWaitingForInfrastructureDeletionReason:
		d.Reason, d.Action = c.Reason, "等待基础设施按所有权回收"
	}
	return d
}

func bypassDrain(annotations map[string]string, cfg capi.MachineDeletionSpec) bool {
	_, skip := annotations[capi.ExcludeNodeDrainingAnnotation]
	return skip || cfg.NodeDrainTimeoutSeconds != nil && *cfg.NodeDrainTimeoutSeconds != 0
}

// Membership follows controller references rather than a label or an IP.
// A second deployment may coexist in the same namespace during observation.
func poolMembers(ctx context.Context, api client.Reader, md *capi.MachineDeployment) ([]*capi.Machine, error) {
	var sets capi.MachineSetList
	var all capi.MachineList
	ns := client.InNamespace(md.Namespace)
	if api.List(ctx, &sets, ns) != nil || sets.Continue != "" || api.List(ctx, &all, ns) != nil || all.Continue != "" {
		return nil, ErrObservation
	}
	owned := map[types.UID]string{}
	for i := range sets.Items {
		ms := &sets.Items[i]
		parent := metav1.GetControllerOf(ms)
		if parent == nil || parent.UID != md.UID {
			continue
		}
		if parent.APIVersion != capi.GroupVersion.String() || parent.Kind != poolKind || parent.Name != md.Name ||
			ms.Spec.ClusterName != md.Spec.ClusterName || ms.UID == "" {
			return nil, ErrObservation
		}
		owned[ms.UID] = ms.Name
	}
	members := make([]*capi.Machine, 0, len(all.Items))
	for i := range all.Items {
		m := &all.Items[i]
		parent := metav1.GetControllerOf(m)
		if parent == nil || owned[parent.UID] == "" {
			if m.Labels[capi.MachineDeploymentNameLabel] == md.Name {
				return nil, ErrObservation
			}
			continue
		}
		_, control := m.Labels[capi.MachineControlPlaneLabel]
		if control || parent.APIVersion != capi.GroupVersion.String() || parent.Kind != "MachineSet" || parent.Name != owned[parent.UID] ||
			m.Spec.ClusterName != md.Spec.ClusterName || m.UID == "" {
			return nil, ErrObservation
		}
		members = append(members, m)
	}
	return members, nil
}

func poolProgress(md *capi.MachineDeployment, members []*capi.Machine) PoolStatus {
	s := PoolStatus{ObservedAt: time.Now().UTC(), Pool: md.Name, PoolUID: md.UID, ResourceVersion: md.ResourceVersion,
		ClusterUID: types.UID(md.Annotations[clusterKey]), Ready: md.Status.ReadyReplicas, Phase: "Resizing",
		Workers: counts(md.Spec.Replicas, md.Status.Replicas, md.Generation, md.Status.ObservedGeneration)}
	for _, m := range members {
		if m.DeletionTimestamp == nil {
			continue
		}
		d := drainStatus(m)
		s.Deleting = append(s.Deleting, d)
		if d.Reason == pdbBlocked {
			s.Phase = drainBlocked
		} else if s.Phase != drainBlocked {
			s.Phase = draining
		}
	}
	slices.SortFunc(s.Deleting, func(a, b DrainStatus) int { return strings.Compare(a.Machine, b.Machine) })
	if len(s.Deleting) == 0 && md.Generation > 0 && md.Status.ObservedGeneration == md.Generation &&
		int64(len(members)) == s.Workers.Desired && s.Workers.Actual != nil && *s.Workers.Actual == s.Workers.Desired &&
		s.Ready != nil && int64(*s.Ready) == s.Workers.Desired && s.Workers.Desired > 0 {
		s.Phase = poolConverged
	}
	return s
}

// ReadPool takes a new snapshot for every poll. Avoid combining a new desired
// revision with members observed before an intervening write.
func ReadPool(ctx context.Context, api client.Client, g ResizeGrant) (PoolStatus, error) {
	return resize(ctx, api, g, nil)
}

// ResizePool uses only the scale subresource. No retries, workload writes,
// direct evictions or infrastructure operations are performed.
func ResizePool(ctx context.Context, api client.Client, g ResizeGrant, req ResizeRequest) (PoolStatus, error) {
	return resize(ctx, api, g, &req)
}

func resize(ctx context.Context, api client.Client, g ResizeGrant, req *ResizeRequest) (PoolStatus, error) {
	if !g.authorized(ctx, api) {
		return PoolStatus{}, denied
	}
	md, err := g.target(ctx, api)
	if err != nil {
		return PoolStatus{}, err
	}
	if req != nil {
		if req.PoolUID != md.UID || req.ResourceVersion == "" || req.ResourceVersion != md.ResourceVersion {
			return PoolStatus{}, errResizeConflict
		}
		if errs := webhook.ValidateReplicas(1, req.Replicas, g.WorkerCapacity); len(errs) != 0 {
			return PoolStatus{}, &FieldError{errs[0].Field, errs[0].Detail}
		}
	}
	members, err := poolMembers(ctx, api, md)
	if err != nil {
		return PoolStatus{}, err
	}
	current, err := g.target(ctx, api)
	if err != nil || !g.authorized(ctx, api) {
		return PoolStatus{}, denied
	}
	if current.ResourceVersion != md.ResourceVersion {
		return PoolStatus{}, errResizeConflict
	}
	s := poolProgress(md, members)
	if req == nil || req.Replicas == *md.Spec.Replicas {
		return s, nil
	}
	if s.Phase != poolConverged {
		return PoolStatus{}, errors.New("ResizePending")
	}
	if req.Replicas < *md.Spec.Replicas && (bypassDrain(md.Spec.Template.Annotations, md.Spec.Template.Spec.Deletion) ||
		slices.ContainsFunc(members, func(m *capi.Machine) bool { return bypassDrain(m.Annotations, m.Spec.Deletion) })) {
		return PoolStatus{}, errors.New("UnsafeDrainPolicy")
	}
	return applyResize(ctx, api, g, md, req.Replicas)
}

func applyResize(ctx context.Context, api client.Client, g ResizeGrant, md *capi.MachineDeployment, replicas int32) (PoolStatus, error) {
	scale := &autoscaling.Scale{TypeMeta: metav1.TypeMeta{APIVersion: autoscaling.SchemeGroupVersion.String(), Kind: "Scale"},
		ObjectMeta: metav1.ObjectMeta{Name: md.Name, Namespace: md.Namespace, ResourceVersion: md.ResourceVersion, UID: md.UID},
		Spec:       autoscaling.ScaleSpec{Replicas: replicas}}
	err := api.SubResource("scale").Update(ctx, md, client.WithSubResourceBody(scale))
	switch {
	case apierrors.IsConflict(err):
		return PoolStatus{}, errResizeConflict
	case apierrors.IsForbidden(err), apierrors.IsUnauthorized(err):
		return PoolStatus{}, denied
	case err != nil || scale.UID != g.PoolUID || scale.Spec.Replicas != replicas:
		return PoolStatus{}, errResizeUnknown
	}
	status, err := ReadPool(ctx, api, g)
	if err != nil || status.Workers.Desired != int64(replicas) {
		return PoolStatus{}, errResizeUnknown
	}
	return status, nil
}
