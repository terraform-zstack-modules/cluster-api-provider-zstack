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

package guest

import (
	"net/http"
	"testing"
	"time"

	coord "k8s.io/api/coordination/v1"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/registration"
)

func TestCancellationConnectionBinding(t *testing.T) {
	var l lease.Lease
	l.ClusterUID = "cluster-original"
	h := registration.History{Revision: "issued", ClusterUID: l.ClusterUID, Until: time.Now().Add(time.Minute)}
	if !sameCluster(l, h, l, h) {
		t.Fatal("identical cancellation binding rejected")
	}
	for _, change := range []func(*lease.Lease, *registration.History){
		func(a *lease.Lease, _ *registration.History) { a.ClusterUID = "changed-cluster" },
		func(a *lease.Lease, _ *registration.History) { a.ReservationRevision = "changed-reservation" },
		func(_ *lease.Lease, b *registration.History) { b.Binding.PolicyGeneration++ },
		func(_ *lease.Lease, b *registration.History) { b.PrincipalUID = "changed-principal" },
		func(_ *lease.Lease, b *registration.History) { b.Binding.CredentialResourceVersion = "changed" },
		func(_ *lease.Lease, b *registration.History) { b.Revision = "changed" },
	} {
		a, b := l, h
		change(&a, &b)
		if sameCluster(l, h, a, b) {
			t.Fatal("shared access survived binding change")
		}
	}
	h.Until = time.Now()
	if sameCluster(l, h, l, h) {
		t.Fatal("expired history authorized")
	}
}

func TestCancellationSessionChecksEveryNode(t *testing.T) {
	ctx := t.Context()
	node := &core.Node{ObjectMeta: meta.ObjectMeta{Name: "worker", UID: "worker-id"}}
	node.Spec.ProviderID = "provider"
	node.Status.NodeInfo.BootID = "boot"
	seconds := int32(40)
	now := meta.NewMicroTime(time.Now().Add(-time.Second))
	owner := meta.OwnerReference{APIVersion: "v1", Kind: "Node", Name: node.Name, UID: node.UID}
	l := &coord.Lease{ObjectMeta: meta.ObjectMeta{Name: node.Name, Namespace: "kube-node-lease", OwnerReferences: []meta.OwnerReference{owner}}, Spec: coord.LeaseSpec{HolderIdentity: &node.Name, LeaseDurationSeconds: &seconds, RenewTime: &now}}
	key := []byte("test")
	cfg := &rest.Config{}
	cfg.KeyData = key
	system := &core.Namespace{ObjectMeta: meta.ObjectMeta{Name: meta.NamespaceSystem, UID: "original"}}
	w := &cluster{api: fake.NewClientBuilder().WithObjects(system, node, l).Build(), transport: &http.Transport{}, config: cfg, system: "original"}
	s := targetSession{w: w}
	var f frame
	f.m.Status.NodeRef.Name = node.Name
	f.t.Subject.NodeUID = node.UID
	f.z.Spec.ProviderID = node.Spec.ProviderID
	if !s.attach(ctx, &f) || f.w != w || f.t.Subject.BootID != "boot" {
		t.Fatal("second node was not checked on the original connection")
	}
	for _, change := range []func(*frame){
		func(v *frame) { v.t.Subject.NodeUID = "changed-node" },
		func(v *frame) { v.t.Subject.BootID = "changed-boot" },
		func(v *frame) { v.z.Spec.ProviderID = "changed-provider" },
		func(v *frame) { v.m.Status.NodeRef.Name = "changed-name" },
	} {
		other := f
		other.w = nil
		change(&other)
		if s.attach(ctx, &other) {
			t.Fatal("stale identity accepted")
		}
	}
	w.system = "changed-system"
	if s.attach(ctx, &f) {
		t.Fatal("replaced workload accepted")
	}
	w.system = system.UID
	if err := w.api.Delete(ctx, l); err != nil {
		t.Fatal(err)
	}
	if s.attach(ctx, &f) {
		t.Fatal("missing lease accepted")
	}
	s.close()
	if s.w != nil || string(key) != "\x00\x00\x00\x00" {
		t.Fatal("workload credentials retained")
	}
}
