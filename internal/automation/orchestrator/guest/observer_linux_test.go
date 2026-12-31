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

package guest

import (
	"strings"
	"testing"
	"time"

	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	mt "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/maintenance"
	nv "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/nodeverify"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/readiness"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/controller"
	svc "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

func TestObserverImageIdentity(t *testing.T) {
	const imported = "docker.io/library/import-2026-12-29"
	ds := desired("system")
	ds.UID = "controller"
	owner := meta.NewControllerRef(ds, apps.SchemeGroupVersion.WithKind("DaemonSet"))
	pod := &core.Pod{
		ObjectMeta: meta.ObjectMeta{UID: "pod", OwnerReferences: []meta.OwnerReference{*owner}},
		Spec:       ds.Spec.Template.Spec,
		Status:     core.PodStatus{Phase: core.PodRunning},
	}
	for _, c := range pod.Spec.Containers {
		pod.Status.ContainerStatuses = append(pod.Status.ContainerStatuses, core.ContainerStatus{
			Name: c.Name, Image: probe, ImageID: configID, Ready: true,
			State: core.ContainerState{Running: &core.ContainerStateRunning{}},
		})
	}
	for _, tc := range []struct {
		image, id string
		valid     bool
	}{
		{probe, configID, true},
		{probe, "containerd://" + manifest, true},
		{probe, "registry.k8s.io/e2e-test-images/busybox@" + manifest, true},
		{probe, imported + "@" + manifest, true},
		{probe, imported, false},
		{probe, probe, false},
		{probe, imported + "@" + configID, false},
		{probe, imported + "@sha256:" + strings.Repeat("0", 64), false},
		{probe, "docker.io/library/import-2026-12-30@" + manifest, false},
		{probe, "example.invalid/" + imported + "@" + manifest, false},
		{"example.invalid/other", imported + "@" + manifest, false},
	} {
		for i := range pod.Status.ContainerStatuses {
			got := pod.DeepCopy()
			got.Status.ContainerStatuses[i].Image = tc.image
			got.Status.ContainerStatuses[i].ImageID = tc.id
			if validObserver(got, ds, "system") != tc.valid {
				t.Errorf("container %d image=%q id=%q: expected validity %v", i, tc.image, tc.id, tc.valid)
			}
		}
	}
}

func TestObserverInstall(t *testing.T) {
	env := envtest.Environment{UseExistingCluster: new(false)}
	cfg, err := env.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := env.Stop(); err != nil {
			t.Error(err)
		}
	})
	api, err := client.New(cfg, client.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	var ns core.Namespace
	if err = api.Get(ctx, client.ObjectKey{Name: meta.NamespaceSystem}, &ns); err != nil {
		t.Fatal(err)
	}
	w := &cluster{api: api, system: ns.UID}
	for i := range 2 {
		if err = w.install(ctx); err != nil {
			t.Fatalf("install %d: %v", i, err)
		}
	}
	var ds apps.DaemonSet
	if err = api.Get(ctx, client.ObjectKey{Namespace: namespace, Name: nv.ObserverAccount}, &ds); err != nil {
		t.Fatal(err)
	}
	spec := ds.Spec.Template.Spec
	spec.NodeName = "one"
	owner := meta.NewControllerRef(&ds, apps.SchemeGroupVersion.WithKind("DaemonSet"))
	pod := &core.Pod{ObjectMeta: meta.ObjectMeta{Namespace: namespace, Name: "one", Labels: ds.Labels, OwnerReferences: []meta.OwnerReference{*owner}}, Spec: spec}
	if err = api.Create(ctx, pod); err != nil {
		t.Fatal(err)
	}
	pod.Status.Phase = core.PodRunning
	for _, v := range spec.Containers {
		pod.Status.ContainerStatuses = append(pod.Status.ContainerStatuses, core.ContainerStatus{Name: v.Name, Image: probe, ImageID: configID, Ready: true, State: core.ContainerState{Running: &core.ContainerStateRunning{StartedAt: meta.NewTime(time.Now())}}})
	}
	if err = api.Status().Update(ctx, pod); err != nil {
		t.Fatal(err)
	}
	p, err := w.observer(ctx, "one")
	if err != nil || p.UID != pod.UID {
		t.Fatal("expected original observer")
	}
	if _, err = w.observer(ctx, "other"); err == nil {
		t.Fatal("wrong node")
	}
	f := &frame{w: w}
	if !f.revoked(ctx) {
		t.Fatal("empty cluster should have no bootstrap tokens")
	}
	token := &core.Secret{ObjectMeta: meta.ObjectMeta{Namespace: meta.NamespaceSystem, Name: "bootstrap-token-abcdef"}, Type: core.SecretTypeBootstrapToken}
	if err = api.Create(ctx, token); err != nil {
		t.Fatal(err)
	}
	if f.revoked(ctx) {
		t.Fatal("unattributed bootstrap token still present")
	}
	if err = api.Delete(ctx, token); err != nil || !f.revoked(ctx) {
		t.Fatal("revocation readback")
	}
	ds.Spec.Template.Spec.Containers[0].Image = "example.invalid/other"
	if err = api.Update(ctx, &ds); err != nil {
		t.Fatal(err)
	}
	if w.install(ctx) == nil {
		t.Fatal("accepted substituted container")
	}
	if _, err = w.observer(ctx, "one"); err == nil {
		t.Fatal("trusted old pod after template mutation")
	}
}

func TestProfile(t *testing.T) {
	ds := desired("cluster")
	if !profile(&ds.Spec.Template.Spec, "cluster") || profile(&ds.Spec.Template.Spec, "other") {
		t.Fatal("audience fence")
	}
	for _, change := range []func(*core.PodSpec){
		func(s *core.PodSpec) { s.HostPID = true },
		func(s *core.PodSpec) { s.Containers[0].TerminationMessagePath = "/auth/token" },
		func(s *core.PodSpec) { s.Containers[0].SecurityContext.Privileged = new(true) },
		func(s *core.PodSpec) { s.Containers[1].VolumeMounts[0].ReadOnly = false },
		func(s *core.PodSpec) {
			s.Containers[1].VolumeMounts = append(s.Containers[1].VolumeMounts, s.Containers[0].VolumeMounts...)
		},
		func(s *core.PodSpec) { s.Volumes[1].HostPath.Path = "/" },
		func(s *core.PodSpec) { s.Containers[1].Command = []string{"/bin/sh"} },
	} {
		s := ds.Spec.Template.Spec.DeepCopy()
		change(s)
		if profile(s, "cluster") {
			t.Fatal("accepted modified observer")
		}
	}
	var out limited
	out.maxBytes = 5
	if n, err := out.Write([]byte("hello")); n != 5 || err != nil {
		t.Fatal("limit")
	}
	if _, err := out.Write([]byte("!")); err == nil || !out.failed {
		t.Fatal("excess output")
	}
}

func TestSignedAudit(t *testing.T) {
	var j mt.Record
	j.AfterAudit = strings.Repeat("a", 32)
	j.Original.Subject.NodeUID = "node"
	var z infra.ZStackMachine
	z.UID = "machine"
	z.Generation = 4
	z.Status.Conditions = []meta.Condition{{Type: "BootstrapCleanupComplete", ObservedGeneration: 4, Reason: vm.CleanupConfirmed, Status: meta.ConditionTrue, Message: controller.CleanupReceipt(z.UID, "node", j.AfterAudit)}}
	if signed(&z, j) != j.AfterAudit {
		t.Fatal("missing signature")
	}
	j.AfterAudit = strings.Repeat("b", 32)
	if signed(&z, j) != "" {
		t.Fatal("stale audit accepted")
	}
	j.AfterAudit = ""
	z.Status.Conditions[0].Message = ""
	if signed(&z, j) != "" {
		t.Fatal("empty audit accepted")
	}
}

func TestRecoveryWorkerCount(t *testing.T) {
	degraded := readiness.State{Reason: svc.ProbeDegraded, CleanupConfirmed: true}
	passed := readiness.State{Reason: svc.ProbePassed, BusinessReady: true, CleanupConfirmed: true}
	if !recovered(1, degraded) || recovered(2, degraded) || recovered(1, passed) || !recovered(2, passed) || recovered(0, degraded) {
		t.Fatal("probe must reflect current worker target")
	}
	passed.CleanupConfirmed = false
	if recovered(2, passed) {
		t.Fatal("outstanding probes")
	}
}
