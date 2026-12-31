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

package orchestrator

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"testing"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/workload"
)

func TestCancellationReauthorizesOriginal(t *testing.T) {
	const replacement = "replacement-uid"
	ctx := t.Context()
	scheme := runtime.NewScheme()
	if core.AddToScheme(scheme) != nil || infra.AddToScheme(scheme) != nil {
		t.Fatal("scheme")
	}
	request := &infra.ZStackClusterRequest{ObjectMeta: meta.ObjectMeta{Name: "original-test", Namespace: "retirement-tenant", UID: "origin", Finalizers: []string{"test.example/hold"}}}
	var b Binding
	b.Lease.Namespace, b.Lease.Name = request.Namespace, request.Name
	b.History.Target.Key = client.ObjectKeyFromObject(request)
	b.Lease.RequestUID, b.History.Target.UID = request.UID, request.UID
	b.Lease.ClusterUID, b.History.ClusterUID = "original-cluster", "original-cluster"
	b.Lease.InfrastructureUID, b.History.InfrastructureUID = "original-infra", "original-infra"
	pin := workload.AccessPin{SecretUID: "original-secret"}
	raw, err := json.Marshal(pin)
	if err != nil {
		t.Fatal(err)
	}
	frozen := true
	cm := &core.ConfigMap{ObjectMeta: meta.ObjectMeta{Name: fmt.Sprintf("workload-%x", sha256.Sum256([]byte(request.UID))), Namespace: "retirement-system", UID: "retirement-id"}, Immutable: &frozen, Data: map[string]string{"cluster": string(b.History.ClusterUID), "infra": string(b.History.InfrastructureUID), "identity": string(raw)}}
	ip := netip.MustParseAddr("10.35.33.18")
	current := ip
	reads := 0
	a := Access{API: fake.NewClientBuilder().WithScheme(scheme).WithObjects(cm, request).Build(), ProbeNamespace: cm.Namespace, CancelAddress: func(context.Context, Binding) (netip.Addr, error) { reads++; return current, nil }}
	check := a.retirementCheck(b, pin, ip)
	if check(ctx) == nil {
		t.Fatal("active request accepted")
	}
	if a.API.Delete(ctx, request) != nil || check(ctx) != nil {
		t.Fatal("original marked request rejected")
	}
	if reads != 1 || check(ctx) != nil || reads != 2 {
		t.Fatal("each credential read must verify the live address")
	}
	current = netip.MustParseAddr("10.35.33.19")
	if check(ctx) == nil {
		t.Fatal("moved member accepted")
	}
	current = ip
	for _, change := range []func(*Binding){
		func(b *Binding) { b.Lease.RequestUID = replacement },
		func(b *Binding) { b.Lease.ClusterUID = replacement },
		func(b *Binding) { b.Lease.InfrastructureUID = replacement },
	} {
		other := b
		change(&other)
		if a.retirementCheck(other, pin, ip)(ctx) == nil {
			t.Fatal("foreign lease accepted")
		}
	}
	pin.SecretUID = replacement
	if a.retirementCheck(b, pin, ip)(ctx) == nil {
		t.Fatal("Secret replacement accepted")
	}
}
