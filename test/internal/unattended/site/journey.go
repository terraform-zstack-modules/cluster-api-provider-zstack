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

// Package site drives only the requester's API. Independent observers own
// the evidence, including failed submissions and out-of-band recovery.
package site

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
)

var (
	ErrUnconfirmed = errors.New("request outcome unconfirmed")
	ErrChanged     = errors.New("request identity or generation changed")
	ErrObservation = errors.New("independent observation unavailable")
)

// Inspect waits for external confirmation of each stage. It receives no
// requester credentials. Deletion also requires an independent inventory.
type Inspect func(context.Context, Milestone) error

type Milestone struct {
	Key                     client.ObjectKey
	Request                 types.UID
	Generation              int64
	Cluster, Infrastructure string
	Workers                 int32
	Deleted                 bool
}

// RequestEvent contains only the original API request identity and timing.
// The independent observer still verifies every milestone.
type RequestEvent struct {
	Action             string
	Key                client.ObjectKey
	Request            types.UID
	Generation         int64
	ResourceVersion    string
	Started, Completed time.Time
}

type Journey struct {
	Audit   func(RequestEvent) error
	Actor   client.Client
	Key     client.ObjectKey
	Spec    infra.ZStackClusterRequestSpec
	Inspect Inspect
}

func (j Journey) record(action string, started time.Time, obj *infra.ZStackClusterRequest) error {
	if j.Audit != nil && j.Audit(RequestEvent{Action: action, Key: j.Key, Request: obj.UID, Generation: obj.Generation, ResourceVersion: obj.ResourceVersion, Started: started, Completed: time.Now().UTC()}) != nil {
		return ErrObservation
	}
	return nil
}

func (j Journey) valid() bool {
	return j.Actor != nil && j.Inspect != nil && j.Key.Namespace != "" && j.Key.Name != "" && j.Spec.ControlPlaneReplicas == 1 && j.Spec.WorkerReplicas == 2 && j.Spec.IdentityRef != "" && j.Spec.PolicyRef != "" && j.Spec.KubernetesVersion != ""
}

// Each requester mutation gets one HTTP send budget. This also fences
// transparent client-go retries (including Retry-After responses).
type sendKey struct{}

func once(ctx context.Context) context.Context {
	return context.WithValue(ctx, sendKey{}, new(atomic.Bool))
}

// Execute never adopts a preexisting object, retries a write after an
// ambiguous response, or infers reclamation from a missing request.
func (j Journey) Execute(ctx context.Context) (Milestone, error) {
	m := Milestone{Key: j.Key, Workers: 2}
	if _, ok := ctx.Deadline(); !ok || !j.valid() || ctx.Err() != nil {
		return m, ErrChanged
	}
	obj := &infra.ZStackClusterRequest{ObjectMeta: meta.ObjectMeta{Namespace: j.Key.Namespace, Name: j.Key.Name}, Spec: j.Spec}
	started := time.Now().UTC()
	if err := j.Actor.Create(once(ctx), obj); err != nil {
		return m, ErrUnconfirmed
	}
	m.Request, m.Generation = obj.UID, obj.Generation
	owner := obj.Annotations[infra.RequestOwnerAnnotation]
	if owner == "" || obj.UID == "" || obj.Generation != 1 || obj.Spec != j.Spec || client.ObjectKeyFromObject(obj) != j.Key {
		return m, ErrChanged
	}
	if j.record("Submit", started, obj) != nil {
		return m, ErrObservation
	}
	for _, n := range []int32{2, 3, 1} {
		if n != 2 {
			base := obj.DeepCopy()
			obj.Spec.WorkerReplicas = n
			started = time.Now().UTC()
			if j.Actor.Patch(once(ctx), obj, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})) != nil {
				return m, ErrUnconfirmed
			}
			action := "ScaleToThree"
			if n == 1 {
				action = "ScaleToOne"
			}
			if j.record(action, started, obj) != nil {
				return m, ErrObservation
			}
			m.Workers = n
			m.Generation++
			if !j.same(obj, m, owner) {
				return m, ErrChanged
			}
		}
		var err error
		obj, err = j.awaitReady(ctx, m, owner)
		if err != nil {
			return m, err
		}
		m.Cluster, m.Infrastructure = obj.Status.ClusterUID, obj.Status.InfrastructureUID
		if j.Inspect(ctx, m) != nil {
			return m, ErrObservation
		}
		// Observation can outlive a status update. Refresh only the same
		// milestone before the next single-shot patch or delete.
		obj, err = j.awaitReady(ctx, m, owner)
		if err != nil {
			return m, err
		}
	}
	rv := obj.ResourceVersion
	started = time.Now().UTC()
	if j.Actor.Delete(once(ctx), obj, client.Preconditions{UID: &m.Request, ResourceVersion: &rv}) != nil {
		return m, ErrUnconfirmed
	}
	if j.record("Delete", started, obj) != nil {
		return m, ErrObservation
	}
	err := wait.PollUntilContextCancel(ctx, 2*time.Second, true, func(ctx context.Context) (bool, error) {
		var current infra.ZStackClusterRequest
		err := j.Actor.Get(ctx, m.Key, &current)
		if apierrors.IsNotFound(err) {
			return true, nil
		}
		if err != nil {
			return false, ErrUnconfirmed
		}
		if !j.same(&current, m, owner) {
			return false, ErrChanged
		}
		return false, nil
	})
	if err != nil {
		return m, err
	}
	m.Deleted = true
	if j.Inspect(ctx, m) != nil {
		return m, ErrObservation
	}
	return m, nil
}

func (j Journey) awaitReady(ctx context.Context, m Milestone, owner string) (*infra.ZStackClusterRequest, error) {
	var obj *infra.ZStackClusterRequest
	err := wait.PollUntilContextCancel(ctx, 2*time.Second, true, func(ctx context.Context) (bool, error) {
		obj = &infra.ZStackClusterRequest{}
		if j.Actor.Get(ctx, m.Key, obj) != nil {
			return false, ErrUnconfirmed
		}
		if !j.same(obj, m, owner) || obj.DeletionTimestamp != nil {
			return false, ErrChanged
		}
		if !ready(obj, m) {
			return false, nil
		}
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	return obj, ctx.Err()
}

func (j Journey) same(o *infra.ZStackClusterRequest, m Milestone, owner string) bool {
	spec := j.Spec
	spec.WorkerReplicas = m.Workers
	return client.ObjectKeyFromObject(o) == j.Key && o.UID == m.Request && o.ResourceVersion != "" && o.Generation == m.Generation && o.Spec == spec && o.Annotations[infra.RequestOwnerAnnotation] == owner &&
		(m.Cluster == "" || o.Status.ClusterUID == m.Cluster && o.Status.InfrastructureUID == m.Infrastructure)
}
func ready(o *infra.ZStackClusterRequest, m Milestone) bool {
	s := o.Status
	if s.ObservedGeneration != m.Generation || s.ClusterUID == "" || s.InfrastructureUID == "" || s.ClusterUID == s.InfrastructureUID || !slices.Equal(o.Finalizers, []string{infra.RequestFinalizer}) {
		return false
	}
	if m.Workers == 1 {
		return s.Phase == "Degraded" && s.Reason == "SingleWorker"
	}
	return s.Phase == "Ready" && s.Reason == "Delivered"
}
