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

package lifecycle

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"

	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	r "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/retirement"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
)

func (a Controller) probes(ctx context.Context, f *frame) (bool, error) {
	if f.Binding.ClusterUID == "" {
		return len(f.rows) == 0, nil
	}
	if a.ProbeJournal == "" || a.ProbeJournal == f.Target.Key.Namespace {
		return false, r.ErrDenied
	}
	var cm core.ConfigMap
	key := client.ObjectKey{Namespace: a.ProbeJournal, Name: fmt.Sprintf("probe-%x", sha256.Sum256([]byte(f.Binding.ClusterUID)))}
	err := a.API.Get(ctx, key, &cm)
	if apierrors.IsNotFound(err) {
		return true, nil
	}
	var v struct {
		System string
		Latest cluster.ProbeEvidence
	}
	if err != nil || cm.DeletionTimestamp != nil || cm.ResourceVersion == "" || json.Unmarshal([]byte(cm.Data["attempt"]), &v) != nil || v.System == "" || v.Latest.ClusterUID != f.Binding.ClusterUID || v.Latest.Round == "" {
		return false, r.ErrDenied
	}
	return v.Latest.Cleaned, nil
}
func kinds(name, release string) []string {
	out := []string{"Cluster/" + name, "ZStackCluster/" + name, "KubeadmControlPlane/" + name + "-cp", "MachineDeployment/" + name + "-workers"}
	if release != "" {
		out = append(out, "KubeadmConfigTemplate/"+name+"-join-"+release, "ZStackMachineTemplate/"+name+"-cp-"+release, "ZStackMachineTemplate/"+name+"-worker-"+release)
	}
	return out
}
func object(kind string) *unstructured.Unstructured {
	g := schema.GroupVersionKind{Kind: kind, Version: "v1beta2", Group: "cluster.x-k8s.io"}
	switch kind {
	case "KubeadmControlPlane":
		g.Group = "controlplane.cluster.x-k8s.io"
	case "KubeadmConfigTemplate":
		g.Group = "bootstrap.cluster.x-k8s.io"
	case "ZStackCluster", "ZStackMachineTemplate":
		g = infra.GroupVersion.WithKind(kind)
	}
	o := &unstructured.Unstructured{}
	o.SetGroupVersionKind(g)
	return o
}

// Only original declarations are ever pruned. A late admission with no
// durable receipt, or a same-name replacement, requires reconciliation.
func (a Controller) objects(ctx context.Context, f *frame) ([]client.Object, error) {
	var result []client.Object
	seen := 0
	for _, id := range kinds(f.Target.Key.Name, f.h.Original.NodeRelease) {
		kind, name, _ := strings.Cut(id, "/")
		o := object(kind)
		uid := f.h.Objects[id]
		if uid != "" {
			seen++
		}
		err := a.API.Get(ctx, client.ObjectKey{Namespace: f.Target.Key.Namespace, Name: name}, o)
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil || uid == "" || uid != o.GetUID() || o.GetResourceVersion() == "" || f.h.Declaration == "" || o.GetAnnotations()["infrastructure.cluster.x-k8s.io/delivery-request"] != f.h.Declaration {
			return nil, r.ErrDenied
		}
		result = append(result, o)
	}
	if seen != len(f.h.Objects) {
		return nil, r.ErrDenied
	}
	return result, nil
}
func (a Controller) prune(ctx context.Context, f *frame) error {
	pending, err := a.objects(ctx, f)
	if err != nil || len(pending) == 0 {
		return err
	}
	for _, o := range pending {
		kind := o.GetObjectKind().GroupVersionKind().Kind
		if kind == "Cluster" || kind == "ZStackCluster" {
			return r.ErrDenied
		}
	}
	obj := pending[0]
	if obj.GetDeletionTimestamp() != nil {
		return nil
	}
	id, rv := obj.GetUID(), obj.GetResourceVersion()
	return a.API.Delete(ctx, obj, client.Preconditions{UID: &id, ResourceVersion: &rv})
}
