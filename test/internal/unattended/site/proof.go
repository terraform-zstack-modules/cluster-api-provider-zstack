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

package site

import (
	"context"
	"fmt"
	"time"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	mt "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/maintenance"
	core "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// MaintenanceRead is the public correlation projection, never the raw
// grant, bootstrap data or audit identifier. StopClaimed is the original
// controller's durable power request, not the platform completion time.
type MaintenanceRead struct {
	VM, Node, Machine, Create, Stop, Start, StopTask, StartTask string
	StopClaimed, Verified                                       time.Time
}

func (r *observationRun) maintenance(ctx context.Context, m Milestone) error {
	if len(r.probes) == 0 || r.maintenanceKey.Name == "" || r.maintenanceUID == "" {
		return ErrObservation
	}
	var cm core.ConfigMap
	if r.api.Get(ctx, r.maintenanceKey, &cm) != nil || string(cm.UID) != r.maintenanceUID || cm.DeletionTimestamp != nil || len(cm.BinaryData) != 0 {
		return ErrObservation
	}
	var list infra.ZStackMachineList
	if r.api.List(ctx, &list, client.InNamespace(m.Key.Namespace)) != nil || list.Continue != "" {
		return ErrObservation
	}
	machines := map[string]*infra.ZStackMachine{}
	for i := range list.Items {
		z := &list.Items[i]
		if z.Status.VMUUID == "" || machines[z.Status.VMUUID] != nil {
			return ErrObservation
		}
		machines[z.Status.VMUUID] = z
	}
	records := map[string]mt.Record{}
	for id, text := range cm.Data {
		var j mt.Record
		if !decodeSource([]byte(text), &j) || j.RequestUID != string(m.Request) || j.InfrastructureUID != m.Infrastructure ||
			j.Original.Subject.Delivery.Create.Binding.ClusterUID != m.Cluster || j.Original.Subject.Delivery.Create.Binding.VMUUID != id {
			return ErrObservation
		}
		records[string(j.Original.Subject.NodeUID)] = j
	}
	if len(records) != len(cm.Data) {
		return ErrObservation
	}
	members := r.probes[len(r.probes)-1].View.Members
	output := make([]MaintenanceRead, 0, len(members))
	receipts := make([]CleanupRead, 0, len(members))
	prior := make([]CleanupRead, 0)
	for _, member := range members {
		j := records[string(member.NodeUID)]
		op := j.Original.Subject.Delivery.Create
		id := op.Binding.VMUUID
		receipt, err := r.cleanup.confirm(member, machines[id], j, time.Now().UTC())
		if err != nil {
			return err
		}
		receipts = append(receipts, receipt)
		prior = append(prior, r.cleanup.prior(receipt)...)
		output = append(output, MaintenanceRead{VM: id, Node: string(member.NodeUID), Machine: op.Binding.MachineUID, Create: op.ID, Stop: j.StopID, Start: j.StartID, StopTask: j.StopTask, StartTask: j.StartTask, StopClaimed: j.StopClaimed, Verified: j.Verified})
	}
	if err := encodeFile(r.source, fmt.Sprintf("%s.%d.epochs.json", r.boot.Attempt, m.Generation), prior); err != nil {
		return err
	}
	if err := encodeFile(r.source, fmt.Sprintf("%s.%d.receipts.json", r.boot.Attempt, m.Generation), receipts); err != nil {
		return err
	}
	if err := encodeFile(r.source, fmt.Sprintf("%s.%d.maintenance.json", r.boot.Attempt, m.Generation), output); err != nil {
		return err
	}
	return encodeFile(r.source, fmt.Sprintf("%s.%d.probe.json", r.boot.Attempt, m.Generation), r.probes[len(r.probes)-1])
}
