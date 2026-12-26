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

// Package probe runs one isolated workload network acceptance round.
package probe

import (
	"maps"
	"reflect"
	"slices"

	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

const (
	Namespace  = "capz-probe"
	image      = "registry.k8s.io/e2e-test-images/busybox:1.36.1-1"
	label      = "capz-probe"
	serverRole = "server"
	clientRole = "client"
	webPort    = 8080
)

func pod(round, role, node string) *v1.Pod {
	// No resource requests: BestEffort avoids the automatic memory-pressure
	// toleration. Admission defaults must still pass the live placement check.
	p := &v1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: Namespace, Name: role + "-" + round,
		Labels: map[string]string{label: round, "role": role}},
		Spec: v1.PodSpec{
			AutomountServiceAccountToken: new(false), EnableServiceLinks: new(false),
			DNSPolicy:     v1.DNSClusterFirst,
			RestartPolicy: v1.RestartPolicyNever, SchedulerName: v1.DefaultSchedulerName,
			ActiveDeadlineSeconds: new(int64(180)), TerminationGracePeriodSeconds: new(int64(2)),
			SecurityContext: &v1.PodSecurityContext{RunAsNonRoot: new(true), RunAsUser: new(int64(65532)),
				RunAsGroup: new(int64(65532)), SeccompProfile: &v1.SeccompProfile{Type: v1.SeccompProfileTypeRuntimeDefault}},
			Containers: []v1.Container{{Name: role, Image: image, ImagePullPolicy: v1.PullNever,
				TerminationMessagePath: v1.TerminationMessagePathDefault, TerminationMessagePolicy: v1.TerminationMessageReadFile,
				SecurityContext: &v1.SecurityContext{AllowPrivilegeEscalation: new(false), ReadOnlyRootFilesystem: new(true),
					Capabilities: &v1.Capabilities{Drop: []v1.Capability{"ALL"}}}}},
		}}
	field := v1.NodeSelectorRequirement{Key: "metadata.name", Operator: v1.NodeSelectorOpIn, Values: []string{node}}
	selector := &v1.NodeSelector{NodeSelectorTerms: []v1.NodeSelectorTerm{
		{MatchFields: []v1.NodeSelectorRequirement{field}}}}
	p.Spec.Affinity = &v1.Affinity{NodeAffinity: &v1.NodeAffinity{
		RequiredDuringSchedulingIgnoredDuringExecution: selector}}
	return p
}

func server(round, node string) *v1.Pod {
	p := pod(round, serverRole, node)
	field := &v1.ObjectFieldSelector{APIVersion: "v1", FieldPath: "metadata.annotations['marker']"}
	files := []v1.DownwardAPIVolumeFile{{Path: "index.html", FieldRef: field}}
	p.Annotations = map[string]string{"marker": "capz-" + round}
	p.Spec.Volumes = []v1.Volume{{Name: "web", VolumeSource: v1.VolumeSource{
		DownwardAPI: &v1.DownwardAPIVolumeSource{Items: files, DefaultMode: new(int32(0644))}}}}
	c := &p.Spec.Containers[0]
	c.Command = []string{"busybox", "httpd", "-f", "-p", "8080", "-h", "/www"}
	c.VolumeMounts = []v1.VolumeMount{{Name: "web", MountPath: "/www", ReadOnly: true}}
	port := intstr.FromInt32(webPort)
	c.ReadinessProbe = &v1.Probe{PeriodSeconds: 1, ProbeHandler: v1.ProbeHandler{
		TCPSocket: &v1.TCPSocketAction{Port: port}}}
	return p
}

func service(p *v1.Pod) *v1.Service {
	return &v1.Service{ObjectMeta: metav1.ObjectMeta{Name: p.Name, Namespace: Namespace, Labels: maps.Clone(p.Labels)},
		Spec: v1.ServiceSpec{Type: v1.ServiceTypeClusterIP, Selector: maps.Clone(p.Labels),
			Ports: []v1.ServicePort{{Port: webPort, TargetPort: intstr.FromInt32(webPort), Protocol: v1.ProtocolTCP}}}}
}

// Read up to NUL; a delimiter is itself a mismatch. Only fixed verdicts leave the
// client; never include response bytes, wget errors or DNS names in evidence.
const requestScript = `set -eu -o pipefail
expected=$1
shift
for address in "$@"; do
  result=Unavailable
  for i in 1 2 3 4; do
    if result=$(busybox wget -Y off -qO- -T 5 "http://$address:8080/" 2>/dev/null | {
      if IFS= read -r -d "" body; then printf Mismatch
      elif [ "$body" = "$expected" ]; then printf Match
      else printf Mismatch; fi
    }); then break; fi
    result=Unavailable
    sleep 1
  done
  printf '%s\n' "$result"
done > /dev/termination-log`

func client(round, node, podIP, serviceIP, domain string) *v1.Pod {
	p := pod(round, clientRole, node)
	c := &p.Spec.Containers[0]
	c.Command = []string{"/bin/sh", "-c", requestScript, "probe"}
	c.Args = []string{"capz-" + round, podIP, serviceIP, domain}
	return p
}

func unmodified(got, want *v1.Pod) bool {
	spec := got.Spec
	if len(spec.Containers) != 1 || len(spec.InitContainers) != 0 || len(spec.EphemeralContainers) != 0 ||
		spec.AutomountServiceAccountToken == nil || *spec.AutomountServiceAccountToken || spec.HostNetwork ||
		spec.HostIPC || spec.HostPID || len(spec.HostAliases) != 0 || spec.DNSConfig != nil ||
		spec.DNSPolicy != v1.DNSClusterFirst ||
		spec.SecurityContext == nil || spec.SecurityContext.RunAsUser == nil || *spec.SecurityContext.RunAsUser != 65532 {
		return false
	}
	return trustedCommand(got, want)
}

func trustedCommand(got, want *v1.Pod) bool {
	c, w := got.Spec.Containers[0], want.Spec.Containers[0]
	if c.Lifecycle != nil || len(c.VolumeDevices) != 0 || !reflect.DeepEqual(got.Spec.Volumes, want.Spec.Volumes) ||
		!reflect.DeepEqual(c.VolumeMounts, w.VolumeMounts) || c.TerminationMessagePath != w.TerminationMessagePath ||
		c.TerminationMessagePolicy != w.TerminationMessagePolicy || !reflect.DeepEqual(c.SecurityContext, w.SecurityContext) {
		return false
	}
	return c.Image == image && c.ImagePullPolicy == v1.PullNever && c.Name == w.Name &&
		slices.Equal(c.Command, w.Command) && slices.Equal(c.Args, w.Args) && len(c.Env) == 0 && len(c.EnvFrom) == 0 &&
		c.SecurityContext != nil && c.SecurityContext.RunAsUser == nil && c.SecurityContext.Privileged == nil &&
		got.Annotations["marker"] == want.Annotations["marker"] && maps.Equal(got.Labels, want.Labels)
}
