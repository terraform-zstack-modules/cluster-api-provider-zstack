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
	"testing"

	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
)

func TestObserverControlPlaneWhileWorkerPending(t *testing.T) {
	cp := capi.Machine{ObjectMeta: meta.ObjectMeta{UID: "cp", Labels: map[string]string{capi.MachineControlPlaneLabel: ""}}}
	worker := capi.Machine{ObjectMeta: meta.ObjectMeta{UID: "worker"}}
	pending := capi.MachineList{Items: []capi.Machine{worker, cp}}
	if got := observerControlPlane(&pending, 1); got == nil || got.UID != cp.UID {
		t.Fatal("unjoined worker blocked preinstallation")
	}
	gone := cp.DeepCopy()
	now := meta.Now()
	gone.DeletionTimestamp = &now
	for _, bad := range []capi.MachineList{
		{Items: []capi.Machine{worker}},
		{Items: []capi.Machine{cp, cp}},
		{Items: []capi.Machine{*gone}},
		{ListMeta: meta.ListMeta{Continue: "partial"}, Items: []capi.Machine{cp}},
	} {
		if observerControlPlane(&bad, 1) != nil {
			t.Fatal("accepted ambiguous, missing or deleting control plane")
		}
	}
	if observerControlPlane(&pending, 2) != nil {
		t.Fatal("incomplete control plane")
	}
}
