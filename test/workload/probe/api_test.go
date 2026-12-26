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
	"testing"

	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	core "k8s.io/client-go/kubernetes/typed/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

// A real API server exercises admission, defaulting and UID preconditions.
// envtest has neither scheduler nor kubelet; no network outcome is inferred.
func TestProbeAdmissionAndCleanup(t *testing.T) {
	ctx := t.Context()
	env := &envtest.Environment{UseExistingCluster: new(false)}
	cfg, err := env.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := env.Stop(); err != nil {
			t.Error(err)
		}
	})
	api, err := core.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	create := metav1.CreateOptions{}
	ns := &v1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: Namespace, Labels: map[string]string{
		"pod-security.kubernetes.io/enforce": "restricted"}}}
	if _, err = api.Namespaces().Create(ctx, ns, create); err != nil {
		t.Fatal(err)
	}
	account := &v1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "default"}}
	if _, err = api.ServiceAccounts(Namespace).Create(ctx, account, create); err != nil {
		t.Fatal(err)
	}
	pods := api.Pods(Namespace)
	services := api.Services(Namespace)
	s := server("round", "worker-a")
	want := service(s)
	svc, err := services.Create(ctx, want, create)
	if err != nil || !validService(svc, want, svc.Spec.ClusterIP) {
		t.Fatalf("service: %v", err)
	}
	c := client("round", "worker-b", serverIP, svc.Spec.ClusterIP, svc.Name+".capz-probe.svc.cluster.local.")
	r := round{api: api, receipts: []resource{{name: svc.Name, uid: svc.UID, service: true}}}
	for _, p := range []*v1.Pod{s, c} {
		got, err := pods.Create(ctx, p, create)
		if err != nil || !unmodified(got, p) {
			t.Fatalf("pod: %v", err)
		}
		if len(got.Spec.Tolerations) > 2 {
			t.Fatal("unexpected toleration")
		}
		r.receipts = append(r.receipts, resource{name: got.Name, uid: got.UID})
	}
	if !r.cleanup(ctx) {
		t.Fatal("cleanup failed")
	}
	other, err := pods.Create(ctx, s, create)
	if err != nil {
		t.Fatal(err)
	}
	if r.cleanup(ctx) {
		t.Fatal("accepted replacement")
	}
	live, err := pods.Get(ctx, other.Name, metav1.GetOptions{})
	if err != nil || live.UID != other.UID || live.DeletionTimestamp != nil {
		t.Fatal("deleted replacement")
	}
}
