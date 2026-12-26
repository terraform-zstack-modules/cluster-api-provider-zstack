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

package network_test

import (
	"bytes"
	"encoding/json"
	"testing"

	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/templates/addons/cni"
)

func TestOfflineImagesAndProbes(t *testing.T) {
	g := NewWithT(t)
	target, lock := example(t)
	objects, err := cni.Render(target, lock)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(objects).To(HaveLen(38))
	g.Expect(cni.Render(target, lock)).To(Equal(objects))
	var inventory struct {
		Images []struct{ Name, Config, Manifest string }
	}
	g.Expect(json.Unmarshal(lock, &inventory)).To(Succeed())
	images := map[string]int{}
	for _, im := range inventory.Images {
		g.Expect(im.Config).To(MatchRegexp("^sha256:[0-9a-f]{64}$"))
		g.Expect(im.Manifest).To(MatchRegexp("^sha256:[0-9a-f]{64}$"))
		images[im.Name] = 0
		bad := bytes.Replace(lock, []byte(im.Manifest), []byte("sha256:bad"), 1)
		_, err = cni.Render(target, bad)
		g.Expect(err).To(MatchError(cni.ErrMaterials))
	}
	var names []string
	for _, obj := range objects {
		if obj.GetKind() == "ConfigMap" {
			config, _, _ := unstructured.NestedStringMap(obj.Object, "data")
			g.Expect(config["calico_backend"]).To(Equal("vxlan"))
			g.Expect(config["veth_mtu"]).To(Equal("1450"))
		}
		for _, field := range []string{"initContainers", "containers"} {
			list, _, _ := unstructured.NestedSlice(obj.Object, "spec", "template", "spec", field)
			for _, item := range list {
				container := item.(map[string]any)
				name := container["name"].(string)
				names = append(names, name)
				image := container["image"].(string)
				g.Expect(images).To(HaveKey(image))
				images[image]++
				g.Expect(container["imagePullPolicy"]).To(Equal("Never"))
				if name == "calico-node" {
					checkVXLAN(t, container, target)
				}
				if name == "calico-kube-controllers" {
					for _, check := range []string{"readiness", "liveness"} {
						probe := container[check+"Probe"].(map[string]any)
						g.Expect(probe["timeoutSeconds"]).To(Equal(int64(10)))
						cmd, _, err := unstructured.NestedStringSlice(probe, "exec", "command")
						g.Expect(err).NotTo(HaveOccurred())
						g.Expect(cmd).To(Equal([]string{"/usr/bin/calico", "health", "--port=9440", "--type=" + check}))
					}
				}
			}
		}
	}
	g.Expect(names).To(ConsistOf("calico-node", "calico-kube-controllers", "upgrade-ipam",
		"cni-plugins", "install-cni", "ebpf-bootstrap"))
	for _, n := range images {
		g.Expect(n).To(BeNumerically(">", 0))
	}
}

func checkVXLAN(t *testing.T, node map[string]any, target cni.Target) {
	t.Helper()
	g := NewWithT(t)
	env := map[string]any{}
	for _, item := range node["env"].([]any) {
		entry := item.(map[string]any)
		env[entry["name"].(string)] = entry["value"]
	}
	g.Expect(env["CLUSTER_TYPE"]).To(Equal("k8s"))
	g.Expect(env["CALICO_IPV4POOL_IPIP"]).To(Equal("Never"))
	g.Expect(env["CALICO_IPV4POOL_VXLAN"]).To(Equal("Always"))
	g.Expect(env["CALICO_IPV4POOL_CIDR"]).To(Equal(target.PodCIDR))
	g.Expect(env["IP_AUTODETECTION_METHOD"]).To(Equal("cidr=" + target.NodeCIDR))
	for probe, flag := range map[string]string{"livenessProbe": "--felix-live", "readinessProbe": "--felix-ready"} {
		cmd, ok, err := unstructured.NestedStringSlice(node, probe, "exec", "command")
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(ok).To(BeTrue())
		g.Expect(cmd).To(Equal([]string{"calico", "component", "node", "health", flag}))
	}
}

func TestNetworkAndMaterialPreflight(t *testing.T) {
	base, lock := example(t)
	for name, change := range map[string]func(*cni.Target){
		"absent measurement": func(v *cni.Target) { v.MeasuredPathMTU = 0 },
		"large MTU":          func(v *cni.Target) { v.MTU++ },
		"unknown port":       func(v *cni.Target) { v.UDP4789Verified = false },
		"unknown routes":     func(v *cni.Target) { v.Routes = nil },
		"nested network":     func(v *cni.Target) { v.ServiceCIDR = "10.32.128.0/17" },
		"management":         func(v *cni.Target) { v.PodCIDR = v.ManagementCIDR },
		"node":               func(v *cni.Target) { v.ServiceCIDR = v.NodeCIDR },
		"malformed":          func(v *cni.Target) { v.PodCIDR = "10.30.2.1/16" },
		"route conflict":     func(v *cni.Target) { v.Routes = []string{"10.96.0.0/24"} },
	} {
		t.Run(name, func(t *testing.T) {
			target := base
			change(&target)
			count, err := cni.Install(t.Context(), target, lock, nil, "")
			g := NewWithT(t)
			g.Expect(err).To(MatchError(cni.ErrNetwork))
			g.Expect(count).To(BeZero())
		})
	}
	g := NewWithT(t)
	for _, corrupt := range [][]byte{nil, bytes.Replace(lock, []byte("third-party-cni-plugins"), []byte("missing"), 1),
		bytes.Replace(lock, []byte("v3.33.0"), []byte("wrong-release"), 1)} {
		_, err := cni.Render(base, corrupt)
		g.Expect(err).To(MatchError(cni.ErrMaterials))
	}
	base.Routes = []string{"10.33.0.0/16"}
	base.MeasuredPathMTU, base.MTU = 1400, 1350
	_, err := cni.Render(base, lock)
	g.Expect(err).NotTo(HaveOccurred())
}
