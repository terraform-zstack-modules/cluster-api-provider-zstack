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

// Package deliverytest builds an inert CABPK chain for adapter tests.
package deliverytest

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

const ProbeText = "## template: jinja\n#cloud-config\n# {{ v1.instance_id }} \u2603\r\n"

// Source models the Machine -> KubeadmConfig -> Secret chain. In the replay case
// Machine B references the genuine config and data of A, without swapping
// the owner. The original source must prevent entry into either adapter.
func Source(t *testing.T, b c.Binding, replay bool) (vm.BootstrapSource, client.ObjectKey) {
	t.Helper()
	scheme := runtime.NewScheme()
	if corev1.AddToScheme(scheme) != nil || clusterv1.AddToScheme(scheme) != nil {
		t.Fatal("scheme")
	}
	ns := b.Scope.Namespace
	cluster := &clusterv1.Cluster{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "sample", UID: types.UID(b.ClusterUID)}}
	const configName = "marker-config"
	machine := &clusterv1.Machine{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "worker", UID: types.UID(b.MachineUID)}}
	machine.Spec.ClusterName = cluster.Name
	machine.Spec.Bootstrap = clusterv1.Bootstrap{ConfigRef: clusterv1.ContractVersionedObjectReference{
		APIGroup: "bootstrap.cluster.x-k8s.io", Kind: "KubeadmConfig", Name: configName}, DataSecretName: new(configName)}
	owner := metav1.NewControllerRef(machine, clusterv1.GroupVersion.WithKind("Machine"))
	if replay {
		owner.UID = "other-worker"
	}
	config := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "bootstrap.cluster.x-k8s.io/v1beta2", "kind": "KubeadmConfig",
		"status": map[string]any{"initialization": map[string]any{"dataSecretCreated": true}, "dataSecretName": configName},
	}}
	config.SetNamespace(ns)
	config.SetName(configName)
	config.SetUID("config-uid")
	config.SetOwnerReferences([]metav1.OwnerReference{*owner})
	labels := map[string]string{clusterv1.ClusterNameLabel: cluster.Name}
	config.SetLabels(labels)
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: configName, UID: "marker-secret", ResourceVersion: "1", Labels: labels,
		OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(config, config.GroupVersionKind())}},
		Type: clusterv1.ClusterSecretType, Data: map[string][]byte{"value": []byte(ProbeText)}}
	reader := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cluster, machine, config, secret).Build()
	return vm.BootstrapSource{Reader: reader}, client.ObjectKeyFromObject(machine)
}
