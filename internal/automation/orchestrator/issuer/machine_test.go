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

package issuer

import (
	"encoding/json"
	"testing"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	g "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

func TestPreparedThenClaimed(t *testing.T) {
	scheme := runtime.NewScheme()
	if core.AddToScheme(scheme) != nil || capi.AddToScheme(scheme) != nil {
		t.Fatal("scheme")
	}
	cluster := &capi.Cluster{ObjectMeta: meta.ObjectMeta{Namespace: "team", Name: "cluster", UID: "cluster"}}
	m := &capi.Machine{ObjectMeta: meta.ObjectMeta{Namespace: "team", Name: "machine", UID: "machine"}}
	m.Spec.ClusterName = cluster.Name
	m.Spec.Bootstrap = capi.Bootstrap{DataSecretName: new("config"), ConfigRef: capi.ContractVersionedObjectReference{Name: "config", Kind: "KubeadmConfig", APIGroup: "bootstrap.cluster.x-k8s.io"}}
	cfg := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "bootstrap.cluster.x-k8s.io/v1beta2", "kind": "KubeadmConfig", "status": map[string]any{"dataSecretName": "config", "initialization": map[string]any{"dataSecretCreated": true}}}}
	cfg.SetName("config")
	cfg.SetNamespace(m.Namespace)
	cfg.SetUID("config")
	cfg.SetOwnerReferences([]meta.OwnerReference{*meta.NewControllerRef(m, capi.GroupVersion.WithKind("Machine"))})
	cfg.SetLabels(map[string]string{capi.ClusterNameLabel: cluster.Name})
	sec := &core.Secret{ObjectMeta: meta.ObjectMeta{Name: cfg.GetName(), Namespace: m.Namespace, UID: "secret", ResourceVersion: "1", Labels: cfg.GetLabels(), OwnerReferences: []meta.OwnerReference{*meta.NewControllerRef(cfg, cfg.GroupVersionKind())}}, Type: capi.ClusterSecretType, Data: map[string][]byte{"value": []byte("synthetic")}}
	var p publication
	p.config.Site.Scope = c.Scope{Platform: c.Cloud, Project: "project", Namespace: m.Namespace, ConnectionID: "id"}
	p.grant.Evidence.MaxBootstrapBytes = 300
	p.store.Reader = fake.NewClientBuilder().WithScheme(scheme).WithObjects(cluster, m, cfg, sec).Build()
	r := vm.CreateRecord{State: vm.Prepared}
	r.Intent.Operation = c.Operation{ID: "create", Action: c.Create, Binding: c.Binding{Scope: p.config.Site.Scope, VMUUID: "vm", MachineUID: string(m.UID), ClusterUID: string(cluster.UID)}}
	z := &infra.ZStackMachine{}
	first := p.commands(t.Context(), z, m, r)
	if len(first) != 2 || first[0].Target.Action != g.ReadOriginal || first[1].Target.Action != g.CreateVM {
		t.Fatal("not preapproved")
	}
	raw, err := json.Marshal(first)
	if err != nil || len(raw) == 0 {
		t.Fatal("invalid policy")
	}
	r.State = vm.Claimed
	if len(p.commands(t.Context(), z, m, r)) != 1 {
		t.Fatal("unversioned secret")
	}
	r.Delivery = vm.DeliveryVersion{Channel: vm.UserData, SecretUID: sec.UID, ResourceVersion: sec.ResourceVersion}
	actual := p.commands(t.Context(), z, m, r)
	if len(actual) != 2 || actual[1] != first[1] {
		t.Fatal("wire changed after claim")
	}
	r.Delivery.ResourceVersion = "2"
	if len(p.commands(t.Context(), z, m, r)) != 1 {
		t.Fatal("rotated bootstrap approved")
	}
}
