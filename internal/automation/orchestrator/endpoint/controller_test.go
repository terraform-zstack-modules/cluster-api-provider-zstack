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

package endpoint

import (
	"testing"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	auto "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/registration"
)

func TestOriginalOnly(t *testing.T) {
	l := lease.Lease{Namespace: "team", Name: "cluster", Binding: lease.Binding{RequestUID: "request", ClusterUID: "owner", InfrastructureUID: "infra"}, Declaration: "original"}
	h := auto.History{Target: approval.Target{Key: client.ObjectKey{Namespace: l.Namespace, Name: l.Name}, UID: l.RequestUID}, ClusterUID: l.ClusterUID, InfrastructureUID: l.InfrastructureUID, Declaration: l.Declaration, ExternalID: l.Approval().ExternalID,
		Objects: map[string]types.UID{"Cluster/cluster": l.ClusterUID, "ZStackCluster/cluster": l.InfrastructureUID, "one": "1", "two": "2", "three": "3", "four": "4", "five": "5"}}
	if !bound(l, h) {
		t.Fatal("missing original lease")
	}
	h.Objects["Cluster/cluster"] = "replacement"
	if bound(l, h) {
		t.Fatal("adopted a replacement")
	}
}
