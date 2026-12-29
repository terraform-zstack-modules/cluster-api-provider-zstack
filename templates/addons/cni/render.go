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

// Package cni renders and installs the pinned offline Calico workload bundle.
package cni

import (
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/yaml"
)

const (
	Namespace = "kube-system"
	Account   = "capz-cni-installer"
	Version   = "v1.37.4"
	manifest  = "calico.yaml"
	ownerKey  = "infrastructure.cluster.x-k8s.io/cni-target"
	hashKey   = "infrastructure.cluster.x-k8s.io/cni-sha256"
	lockHash  = "ce7dc1e25595b6e7c67e76955a9208898786724453c3f609cd8d3f674ceb52d3"
)

var (
	//go:embed calico.yaml
	source string
	//go:embed lock.json
	lock         []byte
	ErrMaterials = errors.New("CNIMaterialsMismatch")
	ErrNetwork   = errors.New("CNINetworkConflict")
)

type Image struct {
	Name     string `json:"name"`
	Manifest string `json:"manifest"`
	Config   string `json:"config"`
}
type Artifact struct {
	Version string `json:"version"`
	Source  string `json:"source"`
	SHA256  string `json:"sha256"`
}

// Inventory is the CNI projection of the release's offline runtime lock.
type Inventory struct {
	Architecture string              `json:"architecture"`
	Kubernetes   string              `json:"kubernetes"`
	Images       []Image             `json:"images"`
	Materials    map[string]Artifact `json:"materials"`
}

// Target must come from the approved workload plan and underlay measurements.
// Routes are non-default connected or routed prefixes beyond the two base networks.
type Target struct {
	Server          string
	SystemUID       string
	ManagementCIDR  string
	NodeCIDR        string
	PodCIDR         string
	ServiceCIDR     string
	Routes          []string
	MeasuredPathMTU int
	MTU             int
	UDP4789Verified bool
}

func digest(raw []byte) string { return fmt.Sprintf("%x", sha256.Sum256(raw)) }

func verifyLock(runtimeLock []byte) error {
	var pinned, runtime Inventory
	if digest(lock) != lockHash || json.Unmarshal(lock, &pinned) != nil || json.Unmarshal(runtimeLock, &runtime) != nil {
		return ErrMaterials
	}
	m := pinned.Materials[manifest]
	if runtime.Architecture != "" && runtime.Architecture != pinned.Architecture {
		return ErrMaterials
	}
	if pinned.Kubernetes != Version || runtime.Kubernetes != Version || m != runtime.Materials[manifest] ||
		digest([]byte(source)) != m.SHA256 || pinned.Architecture != "linux/amd64" || len(pinned.Images) != 3 {
		return ErrMaterials
	}
	for _, want := range pinned.Images {
		count := 0
		for _, got := range runtime.Images {
			if got.Name == want.Name {
				if got != want {
					return ErrMaterials
				}
				count++
			}
		}
		if count != 1 || !strings.Contains(source, "image: "+want.Name+"\n") {
			return ErrMaterials
		}
	}
	return nil
}

// ValidatePlan checks offline material and network evidence before a live
// workload UID exists. Only Render can bind the manifest to a workload.
func (t Target) ValidatePlan(runtimeLock []byte) error {
	if err := verifyLock(runtimeLock); err != nil {
		return err
	}
	if t.Routes == nil || !t.UDP4789Verified || t.MeasuredPathMTU > 65535 ||
		t.MTU < 1280 || t.MTU != t.MeasuredPathMTU-50 {
		return ErrNetwork
	}
	inputs := []string{t.ManagementCIDR, t.NodeCIDR, t.PodCIDR, t.ServiceCIDR}
	var ranges []netip.Prefix
	for n, value := range append(inputs, t.Routes...) {
		p, err := netip.ParsePrefix(value)
		if err != nil || !p.Addr().Is4() || p != p.Masked() || p.Bits() == 0 ||
			(n < 4 && !p.Addr().IsGlobalUnicast()) || (n == 2 && p.Bits() > 24) {
			return ErrNetwork
		}
		for index, prior := range ranges {
			if (n < 4 || index == 2 || index == 3) && p.Overlaps(prior) {
				return ErrNetwork
			}
		}
		ranges = append(ranges, p)
	}
	return nil
}

// Render checks the node release inventory and the original bytes before
// applying deterministic substitutions to this one pinned upstream release.
func Render(t Target, runtimeLock []byte) ([]unstructured.Unstructured, error) {
	if t.SystemUID == "" {
		return nil, ErrNetwork
	}
	if err := t.ValidatePlan(runtimeLock); err != nil {
		return nil, err
	}
	text := strings.NewReplacer(
		`calico_backend: "bird"`, `calico_backend: "vxlan"`,
		`veth_mtu: "0"`, `veth_mtu: "`+strconv.Itoa(t.MTU)+`"`,
		"imagePullPolicy: IfNotPresent", "imagePullPolicy: Never",
		// Match the controller's liveness budget. Starting the same health
		// binary can exceed the default one second on virtualized workers.
		"                - --type=readiness\n", "                - --type=readiness\n            timeoutSeconds: 10\n",
		`value: "k8s,bgp"`, `value: "k8s"`,
		"CALICO_IPV4POOL_IPIP\n              value: \"Always\"", "CALICO_IPV4POOL_IPIP\n              value: \"Never\"",
		"CALICO_IPV4POOL_VXLAN\n              value: \"Never\"", "CALICO_IPV4POOL_VXLAN\n              value: \"Always\"",
		"# - name: CALICO_IPV4POOL_CIDR\n            #   value: \"192.168.0.0/16\"",
		"- name: CALICO_IPV4POOL_CIDR\n              value: "+t.PodCIDR+
			"\n            - name: IP_AUTODETECTION_METHOD\n              value: cidr="+t.NodeCIDR,
		"                - --bird-live\n", "",
		"                - --bird-ready\n", "",
	).Replace(source)
	decoder := yaml.NewYAMLOrJSONDecoder(strings.NewReader(text), 4096)
	objects := make([]unstructured.Unstructured, 0, 38)
	for {
		var obj unstructured.Unstructured
		err := decoder.Decode(&obj)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || obj.GetName() == "" {
			return nil, ErrMaterials
		}
		// Upstream includes a CRD status stub. Status is server-owned.
		delete(obj.Object, "status")
		annotations := obj.GetAnnotations()
		if annotations == nil {
			annotations = map[string]string{}
		}
		original, err := obj.MarshalJSON()
		if err != nil {
			return nil, ErrMaterials
		}
		annotations[ownerKey], annotations[hashKey] = t.SystemUID, digest(original)
		obj.SetAnnotations(annotations)
		objects = append(objects, obj)
	}
	if len(objects) != 38 {
		return nil, ErrMaterials
	}
	return objects, nil
}
