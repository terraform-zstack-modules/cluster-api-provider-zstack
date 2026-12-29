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

package probe

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	kt "k8s.io/client-go/testing"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
)

const (
	system    = "system"
	secret    = "private-response"
	serverIP  = "10.32.1.5"
	serviceIP = "10.96.0.7"
)

func fixture(workers int) (*fake.Clientset, cluster.WorkloadReport) {
	objects := []runtime.Object{&v1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: metav1.NamespaceSystem, UID: system}}}
	r := cluster.WorkloadReport{Workers: workers, ClusterUID: "cluster", Version: "v1.37.4", ObservedAt: time.Now(),
		CNIReady: true, DNSReady: true}
	for i := 0; i <= workers; i++ {
		name := fmt.Sprintf("node-%d", i)
		m := cluster.MemberStatus{NodeName: name, MachineName: name, NodeUID: types.UID(name), MachineUID: types.UID(name),
			ProviderID: "private-provider/" + name, ControlPlane: i == 0, WorkerEligible: i > 0,
			NodeReady: true, VMRunning: true,
			NodeRefVerified: true}
		n := &v1.Node{ObjectMeta: metav1.ObjectMeta{Name: name, UID: m.NodeUID}}
		n.Spec.ProviderID = m.ProviderID
		n.Status.NodeInfo.KubeletVersion = r.Version
		n.Status.Conditions = []v1.NodeCondition{{Type: v1.NodeReady, Status: v1.ConditionTrue}}
		if i == 0 {
			n.Labels = map[string]string{"node-role.kubernetes.io/control-plane": ""}
		}
		objects = append(objects, n)
		r.Members = append(r.Members, m)
	}
	api := fake.NewSimpleClientset(objects...)
	api.PrependReactor("create", "services", func(a kt.Action) (bool, runtime.Object, error) {
		s := a.(kt.CreateAction).GetObject().(*v1.Service)
		s.UID = "service"
		s.Spec.ClusterIP = serviceIP
		return false, nil, nil
	})
	return api, r
}

func schedulePods(t *testing.T, api *fake.Clientset, scenario string) {
	t.Helper()
	api.PrependReactor("create", "pods", func(a kt.Action) (bool, runtime.Object, error) {
		p := a.(kt.CreateAction).GetObject().(*v1.Pod)
		c := p.Spec.Containers[0]
		if c.Image != image || c.ImagePullPolicy != v1.PullNever || p.Spec.NodeName != "" || len(p.Spec.Tolerations) != 0 ||
			len(c.Resources.Requests) != 0 || len(c.Resources.Limits) != 0 || *p.Spec.SecurityContext.RunAsUser != 65532 {
			t.Fatal("not an ordinary offline pod")
		}
		sel := p.Spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution
		p.Spec.NodeName = sel.NodeSelectorTerms[0].MatchFields[0].Values[0]
		p.UID = types.UID(c.Name)
		p.Status.Conditions = []v1.PodCondition{{Type: v1.PodScheduled, Status: v1.ConditionTrue},
			{Type: v1.PodReady, Status: v1.ConditionTrue}}
		if c.Name == serverRole {
			p.Status.Phase = v1.PodRunning
			p.Status.PodIP = serverIP
			return false, nil, nil
		}
		if c.Args[1] != serverIP || c.Args[2] != serviceIP ||
			c.Args[3] != "server-"+p.Labels[label]+".capz-probe.svc.cluster.local." {
			t.Fatal("wrong path")
		}
		msg := "Match\nMatch\nMatch\n"
		switch scenario {
		case "same":
			p.Spec.NodeName = "node-1"
		case "body":
			msg = "Mismatch\nMatch\nMatch\n"
		case "dns":
			msg = "Match\nMatch\nUnavailable\n"
		case "secret":
			msg = secret
		case "pull":
			p.Spec.Containers[0].ImagePullPolicy = v1.PullAlways
		case "inject":
			p.Spec.Containers[0].TerminationMessagePath = "/tmp/forged"
		case "taint":
			p.Spec.Tolerations = []v1.Toleration{{Key: v1.TaintNodeMemoryPressure}}
		}
		p.Status.Phase = v1.PodSucceeded
		p.Status.ContainerStatuses = []v1.ContainerStatus{{Name: clientRole, State: v1.ContainerState{
			Terminated: &v1.ContainerStateTerminated{Message: msg}}}}
		return false, nil, nil
	})
}

func TestProbeRounds(t *testing.T) {
	for scenario, want := range map[string]string{
		"success": cluster.ProbePassed, "single": cluster.ProbeDegraded, "same": "PodNotScheduled",
		"body": cluster.ProbeMismatch, "dns": cluster.ProbeMismatch, "secret": cluster.ProbeMismatch,
		"inject": unsafe, "pull": unsafe, "taint": "SpecialToleration",
	} {
		t.Run(scenario, func(t *testing.T) {
			workers := 2
			if scenario == "single" {
				workers = 1
			}
			api, r := fixture(workers)
			schedulePods(t, api, scenario)
			e := execute(t.Context(), api.CoreV1(), system, r)
			data, err := json.Marshal(e)
			if err != nil || strings.Contains(string(data), "private") || e.Result != want || !e.Cleaned {
				t.Fatalf("unexpected verdict %s cleaned %t", e.Result, e.Cleaned)
			}
			if (e.Reason(r, time.Now(), time.Minute) == cluster.ProbePassed) != (scenario == "success") {
				t.Fatal("unexpected business readiness")
			}
			pods, err := api.CoreV1().Pods(Namespace).List(t.Context(), metav1.ListOptions{})
			if err != nil || len(pods.Items) != 0 {
				t.Fatal("pod cleanup")
			}
			services, err := api.CoreV1().Services(Namespace).List(t.Context(), metav1.ListOptions{})
			if err != nil || len(services.Items) != 0 {
				t.Fatal("service cleanup")
			}
		})
	}
}

func TestRecheck(t *testing.T) {
	api, r := fixture(2)
	schedulePods(t, api, "success")
	reads := 0
	api.PrependReactor("list", "nodes", func(kt.Action) (bool, runtime.Object, error) {
		reads++
		if reads == 2 {
			return true, &v1.NodeList{}, nil
		}
		return false, nil, nil
	})
	e := execute(t.Context(), api.CoreV1(), system, r)
	if e.Result != cluster.ProbeChanged || !e.Cleaned {
		t.Fatal("stale topology")
	}
}

func TestWrongTarget(t *testing.T) {
	api, r := fixture(2)
	e := execute(t.Context(), api.CoreV1(), "another-system", r)
	if e.Result != "TargetRejected" || !e.Cleaned {
		t.Fatal("wrong target")
	}
	for _, a := range api.Actions() {
		if a.GetVerb() != "get" {
			t.Fatal("unexpected call")
		}
	}
}
