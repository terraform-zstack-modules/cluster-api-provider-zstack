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

package cloud

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"testing"

	u "k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/yaml"
)

func TestExternalTemplate(t *testing.T) {
	template, err := os.ReadFile("../../cluster-template.yaml")
	if err != nil {
		t.Fatal(err)
	}
	input, err := os.ReadFile("../../kubeadm/example.json")
	var vars map[string]string
	if err != nil || json.Unmarshal(input, &vars) != nil {
		t.Fatal("missing example")
	}
	data, err := Render(template, vars)
	if err != nil {
		t.Fatal(err)
	}
	decoder := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(data), 4096)
	count := 0
	for {
		row := new(u.Unstructured)
		err = decoder.Decode(row)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		count++
		switch row.GetKind() {
		case "Cluster":
			host, _, _ := u.NestedString(row.Object, "spec", "controlPlaneEndpoint", "host")
			port, _, _ := u.NestedInt64(row.Object, "spec", "controlPlaneEndpoint", "port")
			if host != vars["ZSTACK_ENDPOINT_HOST"] || port != 6443 {
				t.Fatal("wrong cluster endpoint")
			}
		case "ZStackCluster":
			_, present, _ := u.NestedMap(row.Object, "spec", "controlPlaneEndpoint")
			mode, _, _ := u.NestedString(row.Object, "spec", "endpointPolicy")
			platform, _, _ := u.NestedString(row.Object, "spec", "platform")
			if present || mode != "external" || platform != "cloud" {
				t.Fatal("wrong endpoint policy")
			}
		case "KubeadmControlPlane":
			sans, _, _ := u.NestedStringSlice(row.Object, "spec", "kubeadmConfigSpec",
				"clusterConfiguration", "apiServer", "certSANs")
			if len(sans) != 1 || sans[0] != vars["ZSTACK_ENDPOINT_HOST"] {
				t.Fatal("wrong frontend SAN")
			}
		}
	}
	if count != 7 || bytes.Count(data, []byte("zstack://cloud/{{ v1.instance_id }}")) != 3 {
		t.Fatal("unexpected resource or registration count")
	}
	for _, field := range []string{"certSANs", "provider-id", "endpointPolicy", "kind: Cluster",
		"kind: KubeadmConfigTemplate", "check-node-runtime"} {
		changed := bytes.Replace(template, []byte(field), []byte("unknown"), 1)
		if _, err := Render(changed, vars); err == nil {
			t.Error("accepted changed template", field)
		}
	}
}
