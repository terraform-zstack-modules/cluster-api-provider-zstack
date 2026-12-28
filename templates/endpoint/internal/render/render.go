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

// Package render applies the external TCP variant to the shipped kubeadm template.
package render

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"slices"

	u "k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/yaml"
	syaml "sigs.k8s.io/yaml"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/templates/kubeadm"
)

const (
	clusterAPI  = "cluster.x-k8s.io/v1beta2"
	infraAPI    = "infrastructure.cluster.x-k8s.io/v1alpha1"
	clusterKind = "Cluster"
	infraKind   = "ZStackCluster"
	cpKind      = "KubeadmControlPlane"
	workerKind  = "KubeadmConfigTemplate"
	spec        = "spec"
	endpoint    = "controlPlaneEndpoint"
)

type resource struct{ api, kind, name string }

var errTemplate = errors.New("unexpected external endpoint template")

// Render expects administrator-preflighted variables. Match exact resources
// and node registration fields, never replace arbitrary script or user text.
func Render(template []byte, vars map[string]string, platform c.Platform) ([]byte, error) {
	// A different base template requires review even if its resource
	// names and endpoint fields are unchanged.
	const base = "91ce53d6fbfa538bcd3ac1c669e9ebecf67679e3a07161ab5da3738304572b10"
	sum := sha256.Sum256(template)
	if hex.EncodeToString(sum[:]) != base || (platform != c.Cloud && platform != c.ZSvirt) {
		return nil, errTemplate
	}
	data, err := kubeadm.RenderExternal(template, vars)
	if err != nil {
		return nil, err
	}
	name, release := vars["CLUSTER_NAME"], vars["ZSTACK_NODE_RELEASE"]
	expected := map[resource]bool{
		{clusterAPI, clusterKind, name}:                                               true,
		{infraAPI, infraKind, name}:                                                   true,
		{infraAPI, "ZStackMachineTemplate", name + "-cp-" + release}:                  true,
		{infraAPI, "ZStackMachineTemplate", name + "-worker-" + release}:              true,
		{"controlplane.cluster.x-k8s.io/v1beta2", cpKind, name + "-cp"}:               true,
		{"bootstrap.cluster.x-k8s.io/v1beta2", workerKind, name + "-join-" + release}: true,
		{clusterAPI, "MachineDeployment", name + "-workers"}:                          true,
	}
	reader := yaml.NewYAMLReader(bufio.NewReader(bytes.NewReader(data)))
	var out bytes.Buffer
	for {
		doc, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, errTemplate
		}
		raw, err := syaml.YAMLToJSONStrict(doc)
		obj := new(u.Unstructured)
		if err != nil || obj.UnmarshalJSON(raw) != nil || obj.GetNamespace() != vars["NAMESPACE"] {
			return nil, errTemplate
		}
		key := resource{obj.GetAPIVersion(), obj.GetKind(), obj.GetName()}
		if !expected[key] || !configure(obj, vars, platform) {
			return nil, errTemplate
		}
		delete(expected, key)
		rendered, err := syaml.Marshal(obj.Object)
		if err != nil {
			return nil, errTemplate
		}
		if out.Len() > 0 {
			out.WriteString("---\n")
		}
		out.Write(rendered)
	}
	if len(expected) != 0 {
		return nil, errTemplate
	}
	return out.Bytes(), nil
}

func configure(obj *u.Unstructured, vars map[string]string, platform c.Platform) bool {
	ip := vars["ZSTACK_ENDPOINT_HOST"]
	row := obj.Object
	if _, found, err := u.NestedFieldNoCopy(row, spec, endpoint); err != nil || found {
		return false
	}
	switch obj.GetKind() {
	case clusterKind:
		return u.SetNestedMap(row, map[string]any{"host": ip, "port": int64(6443)}, spec, endpoint) == nil
	case infraKind:
		source, _, _ := u.NestedString(row, spec, "platform")
		policy, _, _ := u.NestedString(row, spec, "endpointPolicy")
		return source == string(c.Cloud) && policy == "managed" &&
			u.SetNestedField(row, string(platform), spec, "platform") == nil &&
			u.SetNestedField(row, "external", spec, "endpointPolicy") == nil
	case cpKind:
		const cp = "kubeadmConfigSpec"
		sans, _, err := u.NestedStringSlice(row, spec, cp, "clusterConfiguration", "apiServer", "certSANs")
		return err == nil && slices.Equal(sans, []string{ip}) &&
			registration(row, platform, spec, cp, "initConfiguration") &&
			registration(row, platform, spec, cp, "joinConfiguration")
	case workerKind:
		return registration(row, platform, spec, "template", spec, "joinConfiguration")
	}
	return true
}

func registration(obj map[string]any, platform c.Platform, path ...string) bool {
	path = append(path, "nodeRegistration")
	node, _, err := u.NestedMap(obj, path...)
	if err != nil || node["name"] != "node-{{ v1.instance_id }}" {
		return false
	}
	args, _, err := u.NestedSlice(node, "kubeletExtraArgs")
	if err != nil || len(args) != 1 {
		return false
	}
	arg, ok := args[0].(map[string]any)
	if !ok || arg["name"] != "provider-id" || arg["value"] != "zstack://cloud/{{ v1.instance_id }}" {
		return false
	}
	arg["value"] = "zstack://" + string(platform) + "/{{ v1.instance_id }}"
	return u.SetNestedSlice(obj, args, append(path, "kubeletExtraArgs")...) == nil
}
