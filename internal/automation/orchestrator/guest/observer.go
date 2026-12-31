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
	"context"
	"strings"
	"time"

	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	nv "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/nodeverify"
)

const (
	binary    = "/usr/libexec/capz-guest-observer"
	namespace = nv.ObserverNamespace
	owner     = "infrastructure.cluster.x-k8s.io/guest-cluster"
	// Sealed Noble native profile. The observer account and inventory are
	// verified by the independent read-only disk inspection.
	probe    = "registry.k8s.io/e2e-test-images/busybox:1.36.1-1"
	manifest = "sha256:caec39cad3b12c26600baf6e67ba811ac15d28a9288d0ccdfffb4b318992c3bb"
	configID = "sha256:3e0d9138669908f438c06993e9a6815bbd8c05411b8e9acfc297b3c8b017c28c"
	// The sealed Noble disk also indexes this manifest under ctr's import
	// alias. A rebuilt disk with another alias requires independent review.
	importedProbe = "docker.io/library/import-2026-12-29@" + manifest
)

func desired(system types.UID) *apps.DaemonSet {
	labels := map[string]string{owner: string(system)}
	sec := &core.SecurityContext{AllowPrivilegeEscalation: new(bool), ReadOnlyRootFilesystem: new(true), Capabilities: &core.Capabilities{Drop: []core.Capability{"ALL"}}}
	container := func(name string) core.Container {
		return core.Container{Name: name, Image: probe, ImagePullPolicy: core.PullNever, Command: []string{"/bin/sleep", "86400"}, SecurityContext: sec}
	}
	poll, observe := container("poll"), container("observe")
	poll.VolumeMounts = []core.VolumeMount{{Name: "projection", MountPath: "/auth", ReadOnly: true}}
	spec := core.PodSpec{ServiceAccountName: nv.ObserverAccount, AutomountServiceAccountToken: new(bool), HostNetwork: true, EnableServiceLinks: new(bool),
		Tolerations:     []core.Toleration{{Operator: core.TolerationOpExists}},
		SecurityContext: &core.PodSecurityContext{RunAsNonRoot: new(true), RunAsUser: new(int64(999)), RunAsGroup: new(int64(988)), SeccompProfile: &core.SeccompProfile{Type: core.SeccompProfileTypeRuntimeDefault}}}
	spec.Volumes = []core.Volume{{Name: "projection", VolumeSource: core.VolumeSource{Projected: &core.ProjectedVolumeSource{Sources: []core.VolumeProjection{{ServiceAccountToken: &core.ServiceAccountTokenProjection{Audience: nv.Audience(system), ExpirationSeconds: new(int64(600)), Path: "token"}}}}}}}
	mount := func(name, path string, kind core.HostPathType) {
		spec.Volumes = append(spec.Volumes, core.Volume{Name: name, VolumeSource: core.VolumeSource{HostPath: &core.HostPathVolumeSource{Path: path, Type: &kind}}})
		observe.VolumeMounts = append(observe.VolumeMounts, core.VolumeMount{Name: name, MountPath: path, ReadOnly: name != "mark"})
	}
	mount("observer", binary, core.HostPathFile)
	mount("state", "/var/lib/capz-guest", core.HostPathDirectory)
	mount("mark", "/var/lib/capz-guest/watermark", core.HostPathFile)
	mount("live", "/run/capz-guest", core.HostPathDirectory)
	mount("public", "/run/cloud-init/instance-data.json", core.HostPathFile)
	spec.Containers = []core.Container{poll, observe}
	return &apps.DaemonSet{ObjectMeta: meta.ObjectMeta{Name: nv.ObserverAccount, Namespace: namespace, Labels: labels}, Spec: apps.DaemonSetSpec{Selector: &meta.LabelSelector{MatchLabels: labels}, Template: core.PodTemplateSpec{ObjectMeta: meta.ObjectMeta{Labels: labels}, Spec: spec}}}
}

func profile(got *core.PodSpec, system types.UID) bool {
	want := desired(system).Spec.Template.Spec
	if len(got.Containers) != 2 || len(got.Volumes) != len(want.Volumes) || len(got.InitContainers)+len(got.EphemeralContainers) != 0 ||
		got.HostIPC || got.HostPID || got.ShareProcessNamespace != nil && *got.ShareProcessNamespace || got.RuntimeClassName != nil ||
		got.ServiceAccountName != want.ServiceAccountName || !got.HostNetwork || got.AutomountServiceAccountToken == nil || *got.AutomountServiceAccountToken ||
		!equality.Semantic.DeepEqual(want.SecurityContext, got.SecurityContext) {
		return false
	}
	for i, v := range got.Volumes {
		if v.Projected != nil {
			projection := *v.Projected
			if projection.DefaultMode != nil && *projection.DefaultMode != 0644 {
				return false
			}
			projection.DefaultMode = nil
			v.Projected = &projection
		}
		if !equality.Semantic.DeepEqual(v, want.Volumes[i]) {
			return false
		}
	}
	for i, c := range got.Containers {
		if c.TerminationMessagePath != "" && c.TerminationMessagePath != core.TerminationMessagePathDefault || c.TerminationMessagePolicy != "" && c.TerminationMessagePolicy != core.TerminationMessageReadFile {
			return false
		}
		c.TerminationMessagePath = ""
		c.TerminationMessagePolicy = ""
		if !equality.Semantic.DeepEqual(c, want.Containers[i]) {
			return false
		}
	}
	return true
}

func (w *cluster) install(ctx context.Context) error {
	labels := map[string]string{owner: string(w.system)}
	objs := []client.Object{&core.Namespace{ObjectMeta: meta.ObjectMeta{Name: namespace, Labels: labels}}, &core.ServiceAccount{ObjectMeta: meta.ObjectMeta{Namespace: namespace, Name: nv.ObserverAccount, Labels: labels}, AutomountServiceAccountToken: new(bool)}, desired(w.system)}
	for _, obj := range objs {
		live := obj.DeepCopyObject().(client.Object)
		err := w.api.Get(ctx, client.ObjectKeyFromObject(obj), live)
		if apierrors.IsNotFound(err) {
			if w.api.Create(ctx, obj) != nil {
				return errDenied
			}
			continue
		}
		if err != nil || live.GetUID() == "" || live.GetDeletionTimestamp() != nil || live.GetLabels()[owner] != string(w.system) {
			return errDenied
		}
		switch o := live.(type) {
		case *apps.DaemonSet:
			if !profile(&o.Spec.Template.Spec, w.system) {
				return errDenied
			}
		case *core.ServiceAccount:
			if o.AutomountServiceAccountToken == nil || *o.AutomountServiceAccountToken {
				return errDenied
			}
		}
	}
	return nil
}

func observerImage(st core.ContainerStatus) bool {
	if st.ImageID == importedProbe {
		return st.Image == probe
	}
	id := strings.TrimPrefix(st.ImageID, "containerd://")
	return id == configID || id == manifest || id == strings.Split(probe, ":")[0]+"@"+manifest
}

func validObserver(p *core.Pod, ds *apps.DaemonSet, system types.UID) bool {
	ref := meta.GetControllerOf(p)
	if p.UID == "" || p.DeletionTimestamp != nil || ref == nil || ref.Kind != "DaemonSet" || ref.UID != ds.UID || ref.Name != ds.Name || ref.APIVersion != "apps/v1" ||
		!profile(&p.Spec, system) || p.Status.Phase != core.PodRunning || len(p.Status.ContainerStatuses) != 2 {
		return false
	}
	seen := map[string]bool{}
	for _, st := range p.Status.ContainerStatuses {
		if st.Name != "poll" && st.Name != "observe" || seen[st.Name] || !st.Ready || st.State.Running == nil || !observerImage(st) {
			return false
		}
		seen[st.Name] = true
	}
	return true
}

func (w *cluster) observer(ctx context.Context, node string) (nv.ObserverPod, error) {
	var pods core.PodList
	var sa core.ServiceAccount
	var ds apps.DaemonSet
	var ns core.Namespace
	k := client.ObjectKey{Namespace: namespace, Name: nv.ObserverAccount}
	if node == "" || w.api.Get(ctx, client.ObjectKey{Name: namespace}, &ns) != nil || ns.DeletionTimestamp != nil || ns.Labels[owner] != string(w.system) ||
		w.api.Get(ctx, k, &sa) != nil || sa.UID == "" || sa.Labels[owner] != string(w.system) || sa.DeletionTimestamp != nil || sa.AutomountServiceAccountToken == nil || *sa.AutomountServiceAccountToken ||
		w.api.Get(ctx, k, &ds) != nil || ds.UID == "" || ds.DeletionTimestamp != nil || ds.Labels[owner] != string(w.system) || !profile(&ds.Spec.Template.Spec, w.system) ||
		w.api.List(ctx, &pods, client.InNamespace(namespace), client.MatchingLabels{owner: string(w.system)}) != nil || pods.Continue != "" {
		return nv.ObserverPod{}, errDenied
	}
	var out nv.ObserverPod
	for i := range pods.Items {
		p := &pods.Items[i]
		if p.Spec.NodeName != node {
			continue
		}
		if out.UID != "" || !validObserver(p, &ds, w.system) {
			return nv.ObserverPod{}, errDenied
		}
		out = nv.ObserverPod{Name: p.Name, UID: p.UID, NodeName: node, AccountUID: sa.UID, DaemonSetUID: ds.UID}
	}
	if out.UID == "" {
		return nv.ObserverPod{}, errDenied
	}
	return out, nil
}

func (l loan) current(ctx context.Context) bool {
	bounded, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	p, err := l.w.observer(bounded, l.pod.NodeName)
	return err == nil && p == l.pod
}
