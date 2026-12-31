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
	"context"

	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/registration"
)

// PrepareObserver installs the same cluster-wide DaemonSet as Maintain before
// every worker has joined. Cancellation may need it to attest cleanup but must
// never create it using the retiring workload route.
func (r Controller) PrepareObserver(ctx context.Context, p *approval.Plan, l lease.Lease, h registration.History) error {
	if p == nil || r.API == nil || p.Target != h.Target || !r.owns(h) {
		return errDenied
	}
	var machines capi.MachineList
	if r.API.List(ctx, &machines, client.InNamespace(h.Target.Key.Namespace), client.MatchingLabels{capi.ClusterNameLabel: h.Target.Key.Name}) != nil {
		return errDenied
	}
	cp := observerControlPlane(&machines, int(p.Request.ControlPlane.Replicas))
	if cp == nil {
		return errDenied
	}
	f, err := r.bind(ctx, p, l, h, client.ObjectKey{Namespace: cp.Namespace, Name: cp.Spec.InfrastructureRef.Name})
	if err != nil || f.m.UID != cp.UID || f.cancelling() || f.open(ctx, true) != nil {
		return errDenied
	}
	f.w.close()
	return nil
}

func observerControlPlane(list *capi.MachineList, expected int) *capi.Machine {
	if list.Continue != "" {
		return nil
	}
	var selected *capi.Machine
	count := 0
	for i := range list.Items {
		m := &list.Items[i]
		if _, ok := m.Labels[capi.MachineControlPlaneLabel]; !ok {
			continue
		}
		if m.UID == "" || m.DeletionTimestamp != nil {
			return nil
		}
		count++
		selected = m
	}
	if count != expected {
		return nil
	}
	return selected
}
