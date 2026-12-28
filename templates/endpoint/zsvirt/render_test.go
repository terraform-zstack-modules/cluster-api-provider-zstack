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

package zsvirt

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"slices"
	"testing"

	u "k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/yaml"
)

func templateInputs(t *testing.T) ([]byte, map[string]string) {
	t.Helper()
	file, err := os.ReadFile("../../cluster-template.yaml")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile("../../kubeadm/example.json")
	if err != nil {
		t.Fatal(err)
	}
	var vars map[string]string
	if err = json.Unmarshal(data, &vars); err != nil {
		t.Fatal(err)
	}
	vars["ZSTACK_PROJECT"] = "cloud-compatible"
	vars["ZSTACK_CONNECTION_SECRET"] = "zsvirt-lab"
	return file, vars
}

func TestZSvirtRender(t *testing.T) {
	file, vars := templateInputs(t)
	data, err := Render(file, vars)
	if err != nil {
		t.Fatal(err)
	}
	dec := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(data), 4096)
	counts := map[string]int{}
	for {
		obj := new(u.Unstructured)
		err := dec.Decode(obj)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		counts[obj.GetKind()]++
		row := obj.Object
		switch obj.GetKind() {
		case "Cluster":
			host, _, _ := u.NestedString(row, "spec", "controlPlaneEndpoint", "host")
			port, _, _ := u.NestedInt64(row, "spec", "controlPlaneEndpoint", "port")
			if host != vars["ZSTACK_ENDPOINT_HOST"] || port != 6443 {
				t.Fatal("wrong client address")
			}
		case "ZStackCluster":
			for field, want := range map[string]string{
				"platform": "zsvirt", "endpointPolicy": "external", "project": vars["ZSTACK_PROJECT"],
				"connectionSecret": vars["ZSTACK_CONNECTION_SECRET"], "networkID": vars["ZSTACK_NETWORK_ID"],
			} {
				got, _, _ := u.NestedString(row, "spec", field)
				if got != want {
					t.Errorf("unexpected %s", field)
				}
			}
		case "KubeadmControlPlane":
			sans, _, _ := u.NestedStringSlice(row, "spec", "kubeadmConfigSpec", "clusterConfiguration", "apiServer", "certSANs")
			if !slices.Equal(sans, []string{vars["ZSTACK_ENDPOINT_HOST"]}) {
				t.Fatal("wrong server certificate")
			}
			checkProviderID(t, row, "spec", "kubeadmConfigSpec", "initConfiguration")
			checkProviderID(t, row, "spec", "kubeadmConfigSpec", "joinConfiguration")
		case "KubeadmConfigTemplate":
			checkProviderID(t, row, "spec", "template", "spec", "joinConfiguration")
		}
	}
	expected := map[string]int{
		"Cluster": 1, "ZStackCluster": 1, "ZStackMachineTemplate": 2, "KubeadmControlPlane": 1,
		"KubeadmConfigTemplate": 1, "MachineDeployment": 1,
	}
	if !maps.Equal(counts, expected) || bytes.Contains(data, []byte("zstack://cloud/")) {
		t.Fatal("incomplete or foreign template")
	}
}

func checkProviderID(t *testing.T, obj map[string]any, path ...string) {
	t.Helper()
	args, _, err := u.NestedSlice(obj, append(path, "nodeRegistration", "kubeletExtraArgs")...)
	if err != nil || len(args) != 1 {
		t.Fatal("missing kubelet arguments")
	}
	item, ok := args[0].(map[string]any)
	if !ok || item["name"] != "provider-id" || item["value"] != "zstack://zsvirt/{{ v1.instance_id }}" {
		t.Fatal("untrusted provider identity")
	}
}

func TestZSvirtRejectTemplateDrift(t *testing.T) {
	source, vars := templateInputs(t)
	for old, next := range map[string]string{
		"zstack://cloud/": "zstack://other/",
		"certSANs:":       "unknownSANs:",
		"platform: cloud": "platform: zsvirt",
	} {
		data, err := Render(bytes.Replace(source, []byte(old), []byte(next), 1), vars)
		if err == nil || data != nil {
			t.Errorf("accepted drift in %s", old)
		}
	}
}
