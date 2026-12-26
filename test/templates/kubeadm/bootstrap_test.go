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
	"crypto/rand"
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"

	"github.com/blang/semver/v4"
	"k8s.io/apimachinery/pkg/runtime"
	bootstrap "sigs.k8s.io/cluster-api/api/bootstrap/kubeadm/v1beta2"
	controlplane "sigs.k8s.io/cluster-api/api/controlplane/kubeadm/v1beta2"
	"sigs.k8s.io/cluster-api/bootstrap/kubeadm/pkg/cloudinit"
	"sigs.k8s.io/cluster-api/bootstrap/kubeadm/pkg/types"
	"sigs.k8s.io/cluster-api/bootstrap/kubeadm/pkg/types/upstream"
	"sigs.k8s.io/yaml"
)

const (
	dataSource  = "zstack"
	instance    = "{{ v1.instance_id }}"
	apiEndpoint = "10.87.0.10:6443"
	kubeadmAPI  = "kubeadm.k8s.io/v1beta4"
)

func checked(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("bootstrap operation failed (%T)", err)
	}
}

func TestCABPK(t *testing.T) {
	all := render(t)
	var cp controlplane.KubeadmControlPlane
	var workers bootstrap.KubeadmConfigTemplate
	convert := runtime.DefaultUnstructuredConverter
	checked(t, convert.FromUnstructured(all[kcp+"/demo-cp"].Object, &cp))
	checked(t, convert.FromUnstructured(all[join+"/demo-join-node-demo-1"].Object, &workers))
	config := cp.Spec.KubeadmConfigSpec
	worker := workers.Spec.Template.Spec
	if config.Format != bootstrap.CloudConfig || worker.Format != bootstrap.CloudConfig ||
		worker.InitConfiguration.IsDefined() || worker.ClusterConfiguration.IsDefined() ||
		!config.JoinConfiguration.IsDefined() || !worker.JoinConfiguration.IsDefined() {
		t.Fatal("incorrect role boundaries")
	}
	version, err := semver.ParseTolerant(cp.Spec.Version)
	checked(t, err)
	// Fill only the synthetic data the CABPK reconciler would read from Cluster.
	network := all[cluster+"/demo"]
	pod := field(t, network, "clusterNetwork.pods.cidrBlocks").([]any)[0].(string)
	service := field(t, network, "clusterNetwork.services.cidrBlocks").([]any)[0].(string)
	config.ClusterConfiguration.ControlPlaneEndpoint = apiEndpoint
	clusterYAML, err := types.MarshalClusterConfigurationForVersion(&config.ClusterConfiguration, version,
		&upstream.AdditionalData{KubernetesVersion: &cp.Spec.Version, ClusterName: new(network.GetName()),
			PodSubnet: &pod, ServiceSubnet: &service})
	checked(t, err)
	initYAML, err := types.MarshalInitConfigurationForVersion(&config.InitConfiguration, version)
	checked(t, err)
	data, err := cloudinit.NewInitControlPlane(&cloudinit.ControlPlaneInput{
		BaseUserData: cloudinit.BaseUserData{
			PreKubeadmCommands: config.PreKubeadmCommands, KubernetesVersion: version},
		ClusterConfiguration: clusterYAML, InitConfiguration: initYAML,
	})
	checked(t, err)
	checkPayload(t, data, "init", strings.Repeat("a", 32), "")
	if !reflect.DeepEqual(config.InitConfiguration.NodeRegistration, config.JoinConfiguration.NodeRegistration) {
		t.Fatal("control plane registration mismatch")
	}
	for _, letter := range []string{"b", "c"} {
		cfg := worker.JoinConfiguration.DeepCopy()
		if cfg.Discovery.BootstrapToken.IsDefined() || cfg.ControlPlane != nil {
			t.Fatal("worker template contains machine-specific discovery or control plane settings")
		}
		// Unissued, in-memory discovery data. Never submit or persist it.
		var seed [11]byte
		_, err = rand.Read(seed[:])
		checked(t, err)
		ticket := fmt.Sprintf("%x.%x", seed[:3], seed[3:])
		cfg.Discovery.BootstrapToken = bootstrap.BootstrapTokenDiscovery{
			APIServerEndpoint: apiEndpoint, Token: ticket, CACertHashes: []string{"sha256:" + strings.Repeat("f", 64)},
		}
		joinYAML, e := types.MarshalJoinConfigurationForVersion(cfg, version)
		checked(t, e)
		data, e := cloudinit.NewNode(&cloudinit.NodeInput{
			BaseUserData: cloudinit.BaseUserData{
				PreKubeadmCommands: worker.PreKubeadmCommands, KubernetesVersion: version},
			JoinConfiguration: joinYAML,
		})
		checked(t, e)
		checkPayload(t, data, "join", strings.Repeat(letter, 32), ticket)
	}
}

func expand(t *testing.T, raw []byte, id string) []byte {
	t.Helper()
	if !bytes.HasPrefix(raw, []byte("## template: jinja\n#cloud-config\n")) ||
		bytes.Count(raw, []byte(instance)) != 2 {
		t.Fatal("CABPK identity placeholders or Jinja header missing")
	}
	body := bytes.TrimPrefix(raw, []byte("## template: jinja\n"))
	expected := bytes.ReplaceAll(body, []byte(instance), []byte(id))
	if os.Getenv("CAPZ_KUBEADM") != "" {
		const python = `import sys
from cloudinit.handlers.jinja_template import render_jinja_payload
value = render_jinja_payload(sys.stdin.read(), "synthetic", {"v1":{"instance_id":sys.argv[1]}})
sys.stdout.write(value)`
		cmd := exec.CommandContext(t.Context(), "python3", "-c", python, id)
		cmd.Stdin = bytes.NewReader(raw)
		result, err := cmd.Output()
		checked(t, err)
		if !bytes.Equal(bytes.TrimSpace(result), bytes.TrimSpace(expected)) {
			t.Fatal("cloud-init and expected expansion differ")
		}
		return result
	}
	return expected
}

func checkPayload(t *testing.T, raw []byte, role, id, ticket string) {
	t.Helper()
	data := expand(t, raw, id)
	var doc struct {
		Files    []struct{ Path, Content string } `json:"write_files"`
		Commands []string                         `json:"runcmd"`
	}
	checked(t, yaml.Unmarshal(data, &doc))
	if len(doc.Commands) != 3 || !strings.Contains(doc.Commands[0], "$(cloud-id)") ||
		!strings.Contains(doc.Commands[0], "cloud-init query v1.instance_id") ||
		doc.Commands[1] != "check-node-runtime || exit 1" ||
		!strings.HasPrefix(doc.Commands[2], "kubeadm "+role+" --config ") ||
		!strings.Contains(doc.Commands[2], "&& echo success > /run/cluster-api/bootstrap-success.complete") {
		t.Fatal("missing identity, runtime, role or success guard")
	}
	validateGuard(t, doc.Commands[0], id)
	for _, f := range doc.Files {
		if !strings.HasPrefix(f.Path, "/run/kubeadm/") {
			continue
		}
		if !strings.Contains(doc.Commands[2], f.Path) {
			t.Fatal("wrong configuration path")
		}
		checkConfig(t, f.Content, role, id, ticket)
		return
	}
	t.Fatal("missing kubeadm configuration")
}

func checkConfig(t *testing.T, text, role, id, ticket string) {
	t.Helper()
	want := "InitConfiguration"
	if role == "join" {
		want = "JoinConfiguration"
		if !strings.Contains(text, ticket) || strings.Contains(text, "kind: ClusterConfiguration") {
			t.Fatal("worker discovery mismatch")
		}
	} else if !strings.Contains(text, "kind: ClusterConfiguration") ||
		!strings.Contains(text, "podSubnet: 10.32.0.0/16") || !strings.Contains(text, "serviceSubnet: 10.96.0.0/16") {
		t.Fatal("missing control plane networking")
	}
	if role == "init" && !strings.Contains(text, "kubernetesAPICall: 5m0s") {
		t.Fatal("missing API retry window for initial admin RBAC bootstrap")
	}
	for _, required := range []string{"apiVersion: " + kubeadmAPI, "kind: " + want, apiEndpoint, "name: node-" + id,
		"name: provider-id", "value: zstack://cloud/" + id, "criSocket: unix:///run/containerd/containerd.sock",
		"imagePullPolicy: IfNotPresent"} {
		if !strings.Contains(text, required) {
			t.Fatal("incomplete " + role + " configuration: " + required)
		}
	}
	if path := os.Getenv("CAPZ_KUBEADM"); path != "" {
		cmd := exec.CommandContext(t.Context(), path, "config", "validate", "--config", "/dev/stdin")
		cmd.Stdin = strings.NewReader(text)
		checked(t, cmd.Run())
	}
}

func validateGuard(t *testing.T, guard, id string) {
	t.Helper()
	dir := t.TempDir()
	for command, variable := range map[string]string{"cloud-id": "SOURCE", "cloud-init": "IDENTITY"} {
		checked(t, os.WriteFile(dir+"/"+command, []byte("#!/bin/sh\necho \"$"+variable+"\"\n"), 0700))
	}
	for _, tc := range []struct {
		source, value string
		ok            bool
	}{
		{dataSource, id, true}, {"nocloud", id, false}, {dataSource, "", false}, {dataSource, "unresolved", false},
	} {
		cmd := exec.CommandContext(t.Context(), "sh", "-c", guard+"\nexit 0")
		cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin", "SOURCE=" + tc.source, "IDENTITY=" + tc.value}
		if (cmd.Run() == nil) != tc.ok {
			t.Fatal("identity check did not fail closed")
		}
	}
}
