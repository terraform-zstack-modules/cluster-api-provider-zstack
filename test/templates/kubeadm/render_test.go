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

package kubeadm_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/templates/kubeadm"
)

const (
	cluster    = "Cluster"
	infra      = "ZStackCluster"
	machine    = "ZStackMachineTemplate"
	deployment = "MachineDeployment"
	kcp        = "KubeadmControlPlane"
	join       = "KubeadmConfigTemplate"
	namespace  = "team-a"
	root       = "../../../templates/"
)

func example(t *testing.T) ([]byte, map[string]string) {
	t.Helper()
	g := NewWithT(t)
	raw, err := os.ReadFile(root + "cluster-template.yaml")
	g.Expect(err).NotTo(HaveOccurred())
	values, err := os.ReadFile(root + "kubeadm/example.json")
	g.Expect(err).NotTo(HaveOccurred())
	var vars map[string]string
	g.Expect(json.Unmarshal(values, &vars)).To(Succeed())
	return raw, vars
}

func TestRejectedInputs(t *testing.T) {
	g := NewWithT(t)
	raw, vars := example(t)
	for _, name := range []string{"demo-", "-demo", strings.Repeat("a", 50)} {
		modified := maps.Clone(vars)
		modified["CLUSTER_NAME"] = name
		out, err := kubeadm.Render(raw, modified)
		g.Expect(err).To(HaveOccurred())
		g.Expect(out).To(BeNil())
	}
	for key := range vars {
		modified := maps.Clone(vars)
		delete(modified, key)
		out, err := kubeadm.Render(raw, modified)
		g.Expect(err).To(HaveOccurred(), key)
		g.Expect(out).To(BeNil(), key)
	}
	for key, bad := range map[string]string{
		"ZSTACK_NETWORK_ID": "network-a", "ZSTACK_CP_OFFERING": strings.Repeat("A", 32),
		"ZSTACK_DATASOURCE": "NoCloud", "ZSTACK_IMAGE_ID": "x\n---", "KUBERNETES_VERSION": "v1.37.5",
		"CONTROL_PLANE_MACHINE_COUNT": "2", "WORKER_MACHINE_COUNT": "0", "SERVICE_CIDR": "10.32.0.0/24",
	} {
		modified := maps.Clone(vars)
		modified[key] = bad
		out, err := kubeadm.Render(raw, modified)
		g.Expect(err).To(HaveOccurred(), key)
		g.Expect(out).To(BeNil(), key)
	}
}

type objects map[string]*unstructured.Unstructured

func render(t *testing.T) objects {
	t.Helper()
	g := NewWithT(t)
	raw, vars := example(t)
	out, err := kubeadm.Render(raw, vars)
	g.Expect(err).NotTo(HaveOccurred())
	for _, excluded := range []string{
		"external", "cloud-provider", "dataSecretName", "bootstrapToken", "providerID:", "${"} {
		if bytes.Contains(out, []byte(excluded)) {
			t.Fatalf("unexpected %s", excluded)
		}
	}
	result := objects{}
	decoder := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(out), 4096)
	for {
		obj := &unstructured.Unstructured{}
		err := decoder.Decode(obj)
		if errors.Is(err, io.EOF) {
			break
		}
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(obj.GetNamespace()).To(Equal(namespace))
		key := obj.GetKind() + "/" + obj.GetName()
		g.Expect(result).NotTo(HaveKey(key))
		result[key] = obj
	}
	g.Expect(result).To(HaveLen(7))
	return result
}

func field(t *testing.T, obj *unstructured.Unstructured, path string) any {
	t.Helper()
	if obj == nil {
		t.Fatal("missing object")
	}
	value, found, err := unstructured.NestedFieldNoCopy(obj.Object, strings.Split("spec."+path, ".")...)
	if !found || err != nil {
		t.Fatalf("%s missing %s", obj.GetKind(), path)
	}
	return value
}

func TestGraph(t *testing.T) {
	g := NewWithT(t)
	all := render(t)
	for _, edge := range []struct{ from, path, kind, name string }{
		{cluster + "/demo", "infrastructureRef", infra, "demo"},
		{cluster + "/demo", "controlPlaneRef", kcp, "demo-cp"},
		{kcp + "/demo-cp", "machineTemplate.spec.infrastructureRef", machine, "demo-cp-node-demo-1"},
		{deployment + "/demo-workers", "template.spec.infrastructureRef", machine, "demo-worker-node-demo-1"},
		{deployment + "/demo-workers", "template.spec.bootstrap.configRef", join, "demo-join-node-demo-1"},
	} {
		target := all[edge.kind+"/"+edge.name]
		g.Expect(target).NotTo(BeNil())
		g.Expect(field(t, all[edge.from], edge.path)).To(Equal(map[string]any{
			"apiGroup": target.GroupVersionKind().Group, "kind": edge.kind, "name": edge.name,
		}))
	}
	cp, md := all[kcp+"/demo-cp"], all[deployment+"/demo-workers"]
	g.Expect(field(t, cp, "replicas")).To(BeNumerically("==", 1))
	g.Expect(field(t, md, "replicas")).To(BeNumerically("==", 2))
	g.Expect(field(t, md, "clusterName")).To(Equal("demo"))
	g.Expect(field(t, md, "template.spec.clusterName")).To(Equal("demo"))
	g.Expect(field(t, md, "selector.matchLabels")).To(Equal(field(t, md, "template.metadata.labels")))
	g.Expect(field(t, md, "template.spec.version")).To(Equal(field(t, cp, "version")))
	g.Expect(field(t, cp, "version")).To(Equal("v1.37.4"))
	g.Expect(field(t, cp, "kubeadmConfigSpec.clusterConfiguration.apiServer.certSANs")).To(Equal([]any{"10.87.0.10"}))
	g.Expect(field(t, all[infra+"/demo"], "endpointPolicy")).To(Equal("managed"))
	g.Expect(field(t, all[infra+"/demo"], "networkID")).To(Equal(strings.Repeat("1", 32)))
	for role, digit := range map[string]string{"cp": "3", "worker": "4"} {
		mt := all[machine+"/demo-"+role+"-node-demo-1"]
		g.Expect(field(t, mt, "template.spec.imageID")).To(Equal(strings.Repeat("2", 32)))
		g.Expect(field(t, mt, "template.spec.networkID")).To(Equal(field(t, all[infra+"/demo"], "networkID")))
		g.Expect(field(t, mt, "template.spec.offeringID")).To(Equal(strings.Repeat(digit, 32)))
		g.Expect(field(t, mt, "template.spec.rootDiskGiB")).To(BeNumerically("==", 40))
	}
}

func TestServerAdmission(t *testing.T) {
	g := NewWithT(t)
	ctx := t.Context()
	module, err := exec.CommandContext(ctx, "go", "list", "-m", "-f", "{{.Dir}}", "sigs.k8s.io/cluster-api").Output()
	g.Expect(err).NotTo(HaveOccurred())
	crd := func(provider, name string) string {
		return filepath.Join(strings.TrimSpace(string(module)), provider, "config/crd/bases", name+".yaml")
	}
	server := &envtest.Environment{
		UseExistingCluster: new(false), ErrorIfCRDPathMissing: true,
		CRDDirectoryPaths: []string{
			"../../../config/crd/bases",
			crd("core", "cluster.x-k8s.io_clusters"),
			crd("core", "cluster.x-k8s.io_machinedeployments"),
			crd("bootstrap/kubeadm", "bootstrap.cluster.x-k8s.io_kubeadmconfigtemplates"),
			crd("controlplane/kubeadm", "controlplane.cluster.x-k8s.io_kubeadmcontrolplanes"),
		},
	}
	config, err := server.Start()
	g.Expect(err).NotTo(HaveOccurred())
	t.Cleanup(func() { g.Expect(server.Stop()).To(Succeed()) })
	api, err := client.New(config, client.Options{})
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(api.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}})).To(Succeed())
	for id, obj := range render(t) {
		g.Expect(api.Create(ctx, obj, &client.CreateOptions{FieldValidation: metav1.FieldValidationStrict})).To(Succeed(), id)
	}
}
