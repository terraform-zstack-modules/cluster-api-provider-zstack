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
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	g "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	mt "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/maintenance"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/registration"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

func TestPowerHistory(t *testing.T) {
	var j mt.Record
	j.RequestUID = "request"
	j.InfrastructureUID = "infra"
	j.SingleControlPlane = true
	j.InterruptionObserved = true
	j.Phase = mt.Complete
	j.StopID, j.StartID = strings.Repeat("a", 32), strings.Repeat("b", 32)
	j.ApprovalID = strings.Repeat("c", 32)
	j.BeforeAudit, j.AfterAudit = strings.Repeat("d", 32), strings.Repeat("e", 32)
	j.NewBootID = "ba4233e7-349b-4f71-9179-993e63fc89bc"
	j.Original.Infrastructure.Namespace = "team"
	j.Original.Infrastructure.Name = "vm"
	sub := &j.Original.Subject
	sub.MachineInfrastructureUID = "vm"
	sub.TagUUID = strings.Repeat("f", 32)
	sub.BootID = "d5adddfc-10af-49e3-92c3-55fa025de0af"
	sub.NodeUID = "node"
	sub.Delivery.Version = vm.DeliveryVersion{SecretUID: "issuer", ResourceVersion: "1", Channel: vm.UserData}
	b := c.Binding{Scope: c.Scope{Platform: c.Cloud, Namespace: "team", ConnectionID: "c", Project: "p"}, VMUUID: strings.Repeat("1", 32), ClusterUID: "cluster", MachineUID: "machine"}
	op := c.Operation{Binding: b, ID: strings.Repeat("2", 32), Action: c.Create}
	sub.Delivery.Create = op
	now := time.Now().UTC()
	j.Opens, j.Closes = now.Add(-time.Hour), now.Add(time.Hour)
	j.StopClaimed, j.Stopped, j.StartClaimed, j.Running, j.Verified = now.Add(-4*time.Minute), now.Add(-3*time.Minute), now.Add(-2*time.Minute), now.Add(-time.Minute), now
	e := g.Evidence{RequestUID: j.RequestUID, InfrastructureUID: j.InfrastructureUID, Create: op}
	e.Stop = g.PowerEvidence{Target: g.Target{RequestUID: j.RequestUID, InfrastructureUID: j.InfrastructureUID, Create: op, OperationID: j.StopID, Action: g.StopVM}, ObservedAt: j.Stopped, Completed: true, SessionRevoked: true, PowerState: "Stopped"}
	e.Start = g.PowerEvidence{Target: g.Target{RequestUID: j.RequestUID, InfrastructureUID: j.InfrastructureUID, Create: op, OperationID: j.StartID, Action: g.StartVM}, ObservedAt: j.Running, Completed: true, SessionRevoked: true, PowerState: "Running"}
	if !j.Valid() || !powerHistory(j, e) {
		t.Fatal("original history rejected")
	}
	for _, mutate := range []func(*g.Evidence){
		func(v *g.Evidence) { v.Stop.Target.OperationID = j.StartID },
		func(v *g.Evidence) { v.Stop.Completed = false },
		func(v *g.Evidence) { v.Start.SessionRevoked = false },
		func(v *g.Evidence) { v.Start.TaskID = "other" },
		func(v *g.Evidence) { v.Stop.ObservedAt = j.Running },
		func(v *g.Evidence) { v.Start.PowerState = "Stopped" },
	} {
		bad := e
		mutate(&bad)
		if powerHistory(j, bad) {
			t.Fatal("foreign power evidence accepted")
		}
	}
	raw, err := json.Marshal(j)
	if err != nil {
		t.Fatal(err)
	}
	cm := &core.ConfigMap{ObjectMeta: meta.ObjectMeta{Name: mt.LedgerName, Namespace: "protected", UID: "ledger", ResourceVersion: "1"}, Data: map[string]string{b.VMUUID: string(raw)}}
	r := Controller{API: fake.NewClientBuilder().WithObjects(cm).Build(), Namespace: cm.Namespace, MaintenanceUID: cm.UID}
	l := lease.Lease{Binding: lease.Binding{RequestUID: "request"}}
	p := &approval.Plan{}
	if pending, err := r.Resume(t.Context(), p, l, registration.History{}); pending || err != nil {
		t.Fatal("started new maintenance on resume")
	}
	r.MaintenanceUID = "replacement"
	if _, err := r.Resume(t.Context(), p, l, registration.History{}); err == nil {
		t.Fatal("replaced ledger")
	}
}

func TestOnlySelectedMachineCancels(t *testing.T) {
	const poolUID = "original-pool"
	var f frame
	f.p = &approval.Plan{}
	f.h.Target.Key.Name = "sample"
	f.h.Objects = map[string]types.UID{"MachineDeployment/sample-workers": poolUID}
	f.e.PoolUID = poolUID
	f.m.UID = "original-worker"
	f.m.Finalizers = []string{capi.MachineFinalizer}
	f.m.Annotations = map[string]string{identity.RetirementHook: string(f.m.UID)}
	if !f.selected() || f.cancelling() || f.retiring() {
		t.Fatal("armed but not selected")
	}
	now := meta.Now()
	f.m.DeletionTimestamp = &now
	if !f.selected() || !f.cancelling() || !f.retiring() {
		t.Fatal("selected Worker rejected")
	}
	f.e.PoolUID = "foreign"
	if f.selected() {
		t.Fatal("wrong pool accepted")
	}
	f.e.PoolUID = poolUID
	f.m.Labels = map[string]string{capi.MachineControlPlaneLabel: ""}
	if f.selected() {
		t.Fatal("control plane accepted")
	}
	f.m.Labels = nil
	delete(f.m.Annotations, identity.RetirementHook)
	if f.selected() || f.retiring() {
		t.Fatal("lost hook")
	}
	f.z.DeletionTimestamp = &now
	if !f.selected() || !f.cancelling() || f.retiring() {
		t.Fatal("read-only handoff")
	}
	f.p = nil
	f.z.DeletionTimestamp = nil
	if f.selected() {
		t.Fatal("cancellation with missing hook")
	}
	f.m.Annotations[identity.RetirementHook] = string(f.m.UID)
	if !f.selected() || !f.retiring() {
		t.Fatal("switch to cancellation")
	}
}
