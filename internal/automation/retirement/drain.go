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

package retirement

import (
	"context"
	"errors"
	"time"

	apps "k8s.io/api/apps/v1"
	batch "k8s.io/api/batch/v1"
	coord "k8s.io/api/coordination/v1"
	core "k8s.io/api/core/v1"
	policy "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
)

var (
	ErrBudget = errors.New("EvictionDeferred")
	ErrData   = errors.New("DrainProtectionRequired")
)

// Drainer runs before Cluster deletion, when workload access is still live.
// Resolve must re-read the scoped drain grant, machine and protected instance
// from their authoritative sources. It cannot reuse an old Node observation.
type Drainer struct {
	workload  client.Client
	raw       rest.Interface
	SystemUID types.UID
	Resolve   func(context.Context, Work) (identity.NodeEvidence, string, error)
}

// NewDrainer derives both clients from the same verified workload endpoint.
// Use client-go directly for eviction to disable automatic Retry-After POSTs.
func NewDrainer(cfg *rest.Config, system types.UID, resolve func(context.Context, Work) (identity.NodeEvidence, string, error)) (Drainer, error) {
	if cfg == nil || system == "" || resolve == nil {
		return Drainer{}, ErrDenied
	}
	api, e := client.New(cfg, client.Options{})
	if e != nil {
		return Drainer{}, ErrDenied
	}
	raw, e := coreclient.NewForConfig(cfg)
	if e != nil {
		return Drainer{}, ErrDenied
	}
	return Drainer{workload: api, raw: raw.RESTClient(), SystemUID: system, Resolve: resolve}, nil
}

func (d Drainer) node(ctx context.Context, w Work) (*core.Node, error) {
	if d.workload == nil || d.raw == nil || d.SystemUID == "" || d.Resolve == nil || w.Phase != Drain || w.Revision == "" || w.Target.UID == "" {
		return nil, ErrDenied
	}
	evidence, boot, err := d.Resolve(ctx, w)
	if err != nil || boot == "" || w.Original.InfrastructureUID == "" || evidence.Machine == nil || evidence.Machine.Spec.ClusterName != w.Target.Key.Name || evidence.Machine.Namespace != w.Target.Key.Namespace || evidence.Operation != w.Original.Create || evidence.PinnedUID == "" || !evidence.Instance.Running {
		return nil, ErrDenied
	}
	var system core.Namespace
	var nodes core.NodeList
	if d.workload.Get(ctx, client.ObjectKey{Name: meta.NamespaceSystem}, &system) != nil || system.UID != d.SystemUID || system.DeletionTimestamp != nil ||
		d.workload.List(ctx, &nodes) != nil || nodes.Continue != "" {
		return nil, ErrDenied
	}
	uid, reason := evidence.Verify(nodes.Items)
	if reason != identity.VerifiedNode || uid != evidence.PinnedUID {
		return nil, ErrDenied
	}
	for i := range nodes.Items {
		n := &nodes.Items[i]
		if n.UID == uid && n.Status.NodeInfo.BootID == boot && n.Name == evidence.Machine.Status.NodeRef.Name && d.fresh(ctx, n) {
			return n, nil
		}
	}
	return nil, ErrDenied
}

func (d Drainer) fresh(ctx context.Context, n *core.Node) bool {
	var l coord.Lease
	if d.workload.Get(ctx, client.ObjectKey{Namespace: "kube-node-lease", Name: n.Name}, &l) != nil || l.DeletionTimestamp != nil ||
		l.Spec.RenewTime == nil || l.Spec.HolderIdentity == nil || *l.Spec.HolderIdentity != n.Name || l.Spec.LeaseDurationSeconds == nil || len(l.OwnerReferences) != 1 {
		return false
	}
	owner := l.OwnerReferences[0]
	age := time.Since(l.Spec.RenewTime.Time)
	return owner.APIVersion == "v1" && owner.Kind == "Node" && owner.UID == n.UID && owner.Name == n.Name && age >= 0 && age < min(time.Minute, time.Duration(*l.Spec.LeaseDurationSeconds)*time.Second)
}

// Only evict controller-managed workloads with no disposable local storage.
// Unknown ownership, forged mirror annotations and stale controllers block.
func (d Drainer) candidate(ctx context.Context, n *core.Node, p *core.Pod) (bool, error) {
	owner := meta.GetControllerOf(p)
	if owner == nil || owner.UID == "" {
		return false, ErrData
	}
	if _, mirror := p.Annotations[core.MirrorPodAnnotationKey]; mirror {
		if owner.APIVersion == "v1" && owner.Kind == "Node" && owner.UID == n.UID && owner.Name == n.Name {
			return false, nil
		}
		return false, ErrData
	}
	var parent client.Object
	switch owner.APIVersion + "/" + owner.Kind {
	case "apps/v1/DaemonSet":
		parent = &apps.DaemonSet{}
	case "apps/v1/StatefulSet":
		parent = &apps.StatefulSet{}
	case "apps/v1/ReplicaSet":
		parent = &apps.ReplicaSet{}
	case "batch/v1/Job":
		parent = &batch.Job{}
	default:
		return false, ErrData
	}
	if d.workload.Get(ctx, client.ObjectKey{Namespace: p.Namespace, Name: owner.Name}, parent) != nil || parent.GetUID() != owner.UID || parent.GetDeletionTimestamp() != nil {
		return false, ErrData
	}
	if owner.Kind == "DaemonSet" {
		return false, nil
	}
	for _, v := range p.Spec.Volumes {
		if v.PersistentVolumeClaim == nil && v.ConfigMap == nil && v.Secret == nil && v.Projected == nil && v.DownwardAPI == nil {
			return false, ErrData
		}
	}
	return true, nil
}

// Advance performs at most one conditional cordon or one policy/v1 eviction.
// Even a successful mutation needs a subsequent independent read.
func (d Drainer) Advance(ctx context.Context, w Work) (bool, error) {
	n, err := d.node(ctx, w)
	if err != nil {
		return false, err
	}
	if !n.Spec.Unschedulable {
		base := n.DeepCopy()
		n.Spec.Unschedulable = true
		if d.workload.Patch(ctx, n, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})) != nil {
			return false, ErrUnknown
		}
		return false, nil
	}
	var pods core.PodList
	if d.workload.List(ctx, &pods, client.MatchingFields{"spec.nodeName": n.Name}) != nil || pods.Continue != "" {
		return false, ErrDenied
	}
	var victim *core.Pod
	for i := range pods.Items {
		pod := &pods.Items[i]
		if pod.UID == "" || pod.ResourceVersion == "" || pod.Spec.NodeName != n.Name {
			return false, ErrDenied
		}
		evict, e := d.candidate(ctx, n, pod)
		if e != nil {
			return false, e
		}
		if !evict {
			continue
		}
		if pod.DeletionTimestamp != nil {
			return false, nil
		}
		victim = pod
	}
	current, e := d.node(ctx, w)
	if e != nil || current.UID != n.UID || !current.Spec.Unschedulable || current.Status.NodeInfo.BootID != n.Status.NodeInfo.BootID {
		return false, ErrDenied
	}
	if victim == nil {
		return true, nil
	}
	eviction := &policy.Eviction{ObjectMeta: meta.ObjectMeta{Name: victim.Name, Namespace: victim.Namespace}, DeleteOptions: &meta.DeleteOptions{Preconditions: &meta.Preconditions{UID: &victim.UID, ResourceVersion: &victim.ResourceVersion}}}
	if err = d.raw.Post().Namespace(victim.Namespace).Resource("pods").Name(victim.Name).SubResource("eviction").Body(eviction).MaxRetries(0).Do(ctx).Error(); apierrors.IsTooManyRequests(err) {
		return false, ErrBudget
	}
	if err != nil {
		return false, ErrUnknown
	}
	return false, nil
}
