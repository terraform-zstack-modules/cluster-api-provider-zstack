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

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http/httptest"
	"testing"

	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/workload"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/unattended/site"
)

func TestRequest(t *testing.T) {
	var obj infra.ZStackClusterRequest
	obj.Name, obj.Namespace, obj.UID, obj.ResourceVersion, obj.Generation = "demo", "team", "original", "100", 2
	obj.Spec.WorkerReplicas = 2
	m := site.Milestone{Key: client.ObjectKeyFromObject(&obj), Request: obj.UID, Workers: 2, Generation: 2, Cluster: "cluster", Infrastructure: "infra"}
	if matches(&obj, m, false) || !matches(&obj, m, true) {
		t.Fatal("premature report")
	}
	obj.Status.ClusterUID, obj.Status.InfrastructureUID, obj.Status.ObservedGeneration = m.Cluster, m.Infrastructure, 2
	obj.Status.Phase, obj.Status.Reason = "Ready", "Delivered"
	if !matches(&obj, m, false) {
		t.Fatal("ready rejected")
	}
	for _, change := range []func(*infra.ZStackClusterRequest){
		func(o *infra.ZStackClusterRequest) { o.UID = "reused" },
		func(o *infra.ZStackClusterRequest) { o.Generation++ },
		func(o *infra.ZStackClusterRequest) { o.Namespace = "other" },
		func(o *infra.ZStackClusterRequest) { o.Spec.WorkerReplicas++ },
	} {
		copy := obj.DeepCopy()
		change(copy)
		if matches(copy, m, true) || matches(copy, m, false) {
			t.Fatal("accepted changed request")
		}
	}
	obj.Spec.WorkerReplicas, m.Workers = 1, 1
	if matches(&obj, m, false) {
		t.Fatal("single worker healthy")
	}
	obj.Status.Phase, obj.Status.Reason = "Degraded", "SingleWorker"
	if !matches(&obj, m, false) {
		t.Fatal("single worker rejected")
	}
}

func TestPin(t *testing.T) {
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if !publicCA(ca) || publicCA(bytes.Join([][]byte{ca, []byte("secret")}, nil)) || publicCA(append([]byte("private"), ca...)) {
		t.Fatal("CA boundary")
	}
	var o observer
	o.config.Management.SystemUID = "management"
	o.config.ProbeJournal = "probe"
	o.m.Request = "request"
	o.m.Key.Name = "demo"
	h := reg.History{ClusterUID: "original-cluster", InfrastructureUID: "original-infra", Objects: map[string]types.UID{"KubeadmControlPlane/demo-cp": "kcp"}}
	data, e := json.Marshal(workload.AccessPin{KCPUID: "kcp", SecretUID: "secret", ManagementUID: "management", SystemUID: "workload", CA: ca})
	if e != nil {
		t.Fatal(e)
	}
	var cm core.ConfigMap
	cm.Name = fmt.Sprintf("workload-%x", sha256.Sum256([]byte(o.m.Request)))
	cm.Namespace, cm.UID = o.config.ProbeJournal, "journal"
	frozen := true
	cm.Immutable = &frozen
	cm.Data = map[string]string{"identity": string(data), "cluster": string(h.ClusterUID), "infra": string(h.InfrastructureUID)}
	o.api.Client = fake.NewClientBuilder().WithObjects(&cm).Build()
	if _, e = o.pin(t.Context(), h); e != nil {
		t.Fatal(e)
	}
	h.Objects["KubeadmControlPlane/demo-cp"] = "other"
	if _, e = o.pin(t.Context(), h); e == nil {
		t.Fatal("accepted replaced KCP")
	}
	o.api.key = client.ObjectKey{Namespace: "team", Name: o.m.Key.Name}
	if o.api.Get(t.Context(), client.ObjectKey{Namespace: o.api.key.Namespace, Name: "other-kubeconfig"}, &core.Secret{}) != errUnavailable {
		t.Fatal("wrong broker target")
	}
}

func TestInventoryProjection(t *testing.T) {
	pod := core.PodSpec{InitContainers: []core.Container{{Name: "prep", Image: "base"}}, Containers: []core.Container{{Name: "app", Image: "agent", ImagePullPolicy: core.PullIfNotPresent, Env: []core.EnvVar{{Name: "PASSWORD", Value: "never-export"}}}}}
	got := project("node-agent", "uid", pod, core.PodStatus{ContainerStatuses: []core.ContainerStatus{{Name: "app", ImageID: "resolved"}}})
	raw, err := json.Marshal(got)
	if err != nil || bytes.Contains(raw, []byte("never-export")) || got.Images["prep"] != "base" || got.PullPolicies["app"] != "IfNotPresent" || got.ImageIDs["app"] != "resolved" {
		t.Fatal("unsafe or incomplete evidence")
	}
}
