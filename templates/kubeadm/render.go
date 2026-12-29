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

// Package kubeadm processes the Cloud template with clusterctl's variable rules.
package kubeadm

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"

	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/cluster-api/cmd/clusterctl/client/yamlprocessor"
)

const (
	version = "v1.37.4"
	source  = "ZSTACK_DATASOURCE"
)

var uuid = regexp.MustCompile(`^[0-9a-f]{32}$`)
var scalar = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]*$`)

// Render expects the shipped template and trusted, preflighted variables.
// The data source is a verified platform capability, never a client default.
func Render(template []byte, vars map[string]string) ([]byte, error) {
	return render(template, vars, false)
}

// RenderExternal permits explicit sizing only for the approved external
// template. The caller verifies its exact digest before selecting this path.
func RenderExternal(template []byte, vars map[string]string) ([]byte, error) {
	return render(template, vars, true)
}

func render(template []byte, vars map[string]string, external bool) ([]byte, error) {
	if vars[source] != "zstack" {
		return nil, errors.New("unverified ZSTACK_DATASOURCE")
	}
	if vars["KUBERNETES_VERSION"] != version {
		return nil, errors.New("unsupported KUBERNETES_VERSION")
	}
	if vars["CONTROL_PLANE_MACHINE_COUNT"] != "1" {
		return nil, errors.New("expected one control plane")
	}
	for _, key := range []string{"WORKER_MACHINE_COUNT", "ZSTACK_CP_DISK_GIB", "ZSTACK_WORKER_DISK_GIB"} {
		n, err := strconv.ParseInt(vars[key], 10, 32)
		if err != nil || n < 1 || strconv.FormatInt(n, 10) != vars[key] {
			return nil, fmt.Errorf("invalid %s", key)
		}
	}
	for _, key := range []string{"ZSTACK_NETWORK_ID", "ZSTACK_IMAGE_ID"} {
		if !uuid.MatchString(vars[key]) {
			return nil, fmt.Errorf("invalid %s", key)
		}
	}
	template, err := sizing(template, vars, external)
	if err != nil {
		return nil, err
	}
	name := vars["CLUSTER_NAME"]
	if len(validation.IsDNS1123Label(name)) != 0 ||
		len(validation.IsDNS1123Label(name+"-worker-"+vars["ZSTACK_NODE_RELEASE"])) != 0 ||
		len(validation.IsDNS1123Subdomain(vars["ZSTACK_CONNECTION_SECRET"])) != 0 ||
		len(validation.IsDNS1123Label(vars["NAMESPACE"])) != 0 ||
		len(validation.IsDNS1123Label(vars["ZSTACK_NODE_RELEASE"])) != 0 {
		return nil, errors.New("invalid cluster, namespace or node release")
	}
	ip, err := netip.ParseAddr(vars["ZSTACK_ENDPOINT_HOST"])
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() {
		return nil, errors.New("invalid ZSTACK_ENDPOINT_HOST")
	}
	pod, err := netip.ParsePrefix(vars["POD_CIDR"])
	svc, err2 := netip.ParsePrefix(vars["SERVICE_CIDR"])
	if err != nil || err2 != nil || !pod.Addr().Is4() || !svc.Addr().Is4() || pod != pod.Masked() ||
		svc != svc.Masked() || pod.Overlaps(svc) || pod.Contains(ip) || svc.Contains(ip) {
		return nil, errors.New("invalid or overlapping workload CIDRs")
	}
	out, err := yamlprocessor.NewSimpleProcessor().Process(template, func(key string) (string, error) {
		if !scalar.MatchString(vars[key]) {
			return "", fmt.Errorf("missing or unsafe %s", key)
		}
		return vars[key], nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func positive(s string, bits int) bool {
	n, err := strconv.ParseInt(s, 10, bits)
	return err == nil && n > 0 && strconv.FormatInt(n, 10) == s
}

func sizing(template []byte, vars map[string]string, external bool) ([]byte, error) {
	for _, prefix := range []string{"ZSTACK_CP", "ZSTACK_WORKER"} {
		offering := vars[prefix+"_OFFERING"]
		cpu, mem := vars[prefix+"_CPU"], vars[prefix+"_MEMORY_BYTES"]
		if cpu == "" && mem == "" && uuid.MatchString(offering) {
			continue
		}
		if !external || offering != "" || !positive(cpu, 32) || !positive(mem, 64) {
			return nil, errors.New("invalid machine sizing")
		}
		line := []byte(`      offeringID: "` + "${" + prefix + `_OFFERING}"`)
		if bytes.Count(template, line) != 1 {
			return nil, errors.New("unexpected sizing template")
		}
		template = bytes.Replace(template, line, []byte("      cpu: "+cpu+"\n      memoryBytes: "+mem), 1)
	}
	return template, nil
}
