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

package site

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	u "github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/unattended"
)

const (
	testTenant   = "tenant"
	testVersion  = "v1.37.0"
	testPolicy   = "policy"
	testProject  = "project"
	testOriginal = "original"
	testCluster  = "cluster"
	testResidual = "residual"
	testControl  = "control"
)

func journeyKey() client.ObjectKey { return client.ObjectKey{Namespace: "fixture", Name: "sample"} }

type actor struct {
	client.Client
	current *infra.ZStackClusterRequest
	actions []int32
	fault   string
}

func (a *actor) Create(_ context.Context, o client.Object, _ ...client.CreateOption) error {
	obj := o.(*infra.ZStackClusterRequest)
	a.actions = append(a.actions, obj.Spec.WorkerReplicas)
	obj.UID, obj.Generation, obj.ResourceVersion = testOriginal, 1, "1"
	obj.Annotations = map[string]string{infra.RequestOwnerAnnotation: "owner"}
	obj.Finalizers = []string{infra.RequestFinalizer}
	a.current = obj.DeepCopy()
	if a.fault == "lost-create" {
		return errors.New("raw source")
	}
	return nil
}
func (a *actor) Patch(_ context.Context, o client.Object, p client.Patch, _ ...client.PatchOption) error {
	obj := o.(*infra.ZStackClusterRequest)
	a.actions = append(a.actions, obj.Spec.WorkerReplicas)
	data, err := p.Data(o)
	if a.current == nil || err != nil || string(data) != "{\"metadata\":{\"resourceVersion\":\""+a.current.ResourceVersion+"\"},\"spec\":{\"workerReplicas\":"+map[int32]string{3: "3", 1: "1"}[obj.Spec.WorkerReplicas]+"}}" {
		return ErrChanged
	}
	obj.Generation++
	a.current = obj.DeepCopy()
	if a.fault == "lost-patch" {
		return errors.New("raw source")
	}
	return nil
}
func (a *actor) Get(_ context.Context, key client.ObjectKey, o client.Object, _ ...client.GetOption) error {
	if a.current == nil {
		return apierrors.NewNotFound(schema.GroupResource{Resource: "zstackclusterrequests"}, key.Name)
	}
	obj := o.(*infra.ZStackClusterRequest)
	a.current.DeepCopyInto(obj)
	obj.Status = infra.ZStackClusterRequestStatus{Phase: "Ready", Reason: "Delivered", ClusterUID: testCluster, InfrastructureUID: "infra", ObservedGeneration: obj.Generation}
	if obj.Spec.WorkerReplicas == 1 {
		obj.Status.Phase, obj.Status.Reason = "Degraded", "SingleWorker"
	}
	if a.fault == "not-ready" {
		obj.Status.ObservedGeneration--
	}
	if a.fault == "cluster-rebound" {
		obj.Status.ClusterUID = "new-cluster"
	}
	if a.fault == "replaced" {
		obj.UID = "new"
	}
	if a.fault == "drift" && obj.Generation > 1 {
		obj.Status.InfrastructureUID = "recreated"
	}
	return nil
}
func (a *actor) Delete(_ context.Context, o client.Object, opts ...client.DeleteOption) error {
	a.actions = append(a.actions, 0)
	p := (&client.DeleteOptions{}).ApplyOptions(opts).Preconditions
	if p == nil || p.UID == nil || *p.UID != o.GetUID() || p.ResourceVersion == nil || *p.ResourceVersion != o.GetResourceVersion() || *p.ResourceVersion != a.current.ResourceVersion {
		return ErrChanged
	}
	a.current = nil
	if a.fault == "lost-delete" {
		return errors.New("raw source")
	}
	return nil
}
func TestJourney(t *testing.T) {
	for _, tc := range []struct {
		fault  string
		want   error
		writes []int32
	}{
		{"passed", nil, []int32{2, 3, 1, 0}}, {"replaced", ErrChanged, []int32{2}}, {"drift", ErrChanged, []int32{2, 3}},
		{"lost-create", ErrUnconfirmed, []int32{2}}, {"lost-patch", ErrUnconfirmed, []int32{2, 3}}, {"lost-delete", ErrUnconfirmed, []int32{2, 3, 1, 0}},
		{"observer", ErrObservation, []int32{2}}, {testResidual, ErrObservation, []int32{2, 3, 1, 0}},
	} {
		t.Run(tc.fault, func(t *testing.T) {
			a := &actor{fault: tc.fault}
			checked := 0
			j := Journey{Actor: a, Key: journeyKey(), Spec: infra.ZStackClusterRequestSpec{IdentityRef: testTenant, PolicyRef: testPolicy, KubernetesVersion: testVersion, ControlPlaneReplicas: 1, WorkerReplicas: 2}, Inspect: func(_ context.Context, m Milestone) error {
				checked++
				if m.Cluster != testCluster || m.Request != testOriginal || tc.fault == "observer" || m.Deleted && tc.fault == testResidual {
					return errors.New("raw source")
				}
				return nil
			}}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			m, err := j.Execute(ctx)
			if !errors.Is(err, tc.want) || !slices.Equal(a.actions, tc.writes) || err == nil && (!m.Deleted || checked != 4) {
				t.Fatalf("unexpected progress %v %v", a.actions, err)
			}
		})
	}
}

func TestArchive(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "ledger.json")
	if os.WriteFile(f, []byte("{}"), 0600) != nil || os.Symlink(f, filepath.Join(dir, "alias")) != nil {
		t.Fatal("fixture")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if _, err = read(root, "ledger.json"); err != nil {
		t.Fatal(err)
	}
	if _, err = read(root, "alias"); !errors.Is(err, u.ErrEvidence) {
		t.Fatal("symlink")
	}
	if os.Chmod(f, 0644) != nil {
		t.Fatal("fixture")
	}
	if _, err = read(root, "ledger.json"); !errors.Is(err, u.ErrEvidence) {
		t.Fatal("permissions")
	}
	t.Setenv("CAPZ_CLOUD_UNATTENDED_COUNT", "")
	if _, err = RunSite("cloud"); !errors.Is(err, u.ErrLedger) {
		t.Fatal("missing approval")
	}
}

func TestRequesterReceipts(t *testing.T) {
	for _, lost := range []bool{false, true} {
		a := &actor{}
		var log []RequestEvent
		j := Journey{Actor: a, Key: journeyKey(), Spec: infra.ZStackClusterRequestSpec{IdentityRef: testTenant, PolicyRef: testPolicy, KubernetesVersion: testVersion, ControlPlaneReplicas: 1, WorkerReplicas: 2}, Inspect: func(context.Context, Milestone) error { return nil }, Audit: func(event RequestEvent) error {
			log = append(log, event)
			if lost {
				return ErrObservation
			}
			return nil
		}}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		_, err := j.Execute(ctx)
		cancel()
		if lost {
			if !errors.Is(err, ErrObservation) || len(a.actions) != 1 || len(log) != 1 {
				t.Fatal("write repeated after audit failure")
			}
			continue
		}
		if err != nil || len(log) != 4 {
			t.Fatal("request audit", err)
		}
		for i, event := range log {
			if event.Action != []string{"Submit", "ScaleToThree", "ScaleToOne", "Delete"}[i] || event.Request != testOriginal || event.Started.IsZero() || event.Completed.Before(event.Started) || i > 0 && event.Started.Before(log[i-1].Completed) {
				t.Fatal("unbound action")
			}
		}
	}
}

func TestJourneyRefreshAfterInspection(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*actor)
		want   error
	}{
		{"status changed", func(*actor) {}, nil},
		{"cluster changed", func(a *actor) { a.fault = "cluster-rebound" }, ErrChanged},
		{"owner changed", func(a *actor) { a.current.Annotations[infra.RequestOwnerAnnotation] = "changed-owner" }, ErrChanged},
		{"resource version", func(a *actor) { a.current.ResourceVersion = "" }, ErrChanged},
		{"deleted", func(a *actor) { now := meta.Now(); a.current.DeletionTimestamp = &now }, ErrChanged},
		{"unexpected generation", func(a *actor) { a.current.Generation++ }, ErrChanged},
		{"spec", func(a *actor) { a.current.Spec.WorkerReplicas++ }, ErrChanged},
		{"replacement", func(a *actor) { a.current.UID = "replacement-request" }, ErrChanged},
		{"read failed", func(a *actor) { a.current = nil }, ErrUnconfirmed},
		{"lost readiness", func(a *actor) { a.fault = "not-ready" }, context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &actor{}
			var checked []int32
			j := Journey{Actor: a, Key: journeyKey(), Spec: infra.ZStackClusterRequestSpec{IdentityRef: testTenant, PolicyRef: testPolicy, KubernetesVersion: testVersion, ControlPlaneReplicas: 1, WorkerReplicas: 2}, Inspect: func(_ context.Context, m Milestone) error {
				if m.Deleted {
					checked = append(checked, 0)
					return nil
				}
				checked = append(checked, m.Workers)
				a.current.ResourceVersion = []string{"11", "19", "31"}[m.Generation-1]
				tc.mutate(a)
				return nil
			}}
			ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
			defer cancel()
			_, err := j.Execute(ctx)
			want := []int32{2}
			if tc.want == nil {
				want = []int32{2, 3, 1, 0}
			}
			if !errors.Is(err, tc.want) || !slices.Equal(checked, want) || !slices.Equal(a.actions, want) {
				t.Fatalf("inspected %v, sent %v, err %v", checked, a.actions, err)
			}
		})
	}
}
