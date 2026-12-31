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

package lifecycle

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/cleanup"
	g "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/guest/policy"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/pool"
	auto "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/registration"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
)

// No session or workload client is configured. The final in-session CAS
// check can read management state, but it cannot replace the live check.
func TestRecheckManagementOnly(t *testing.T) {
	for _, scale := range []bool{true, false} {
		a, z, create, root := recheckFixture(t, scale)
		ctx := t.Context()
		if !a.RecheckHandoff(ctx, z, create, root) {
			t.Fatalf("rejected original handoff, scale=%t", scale)
		}
		if a.ConfirmHandoff(ctx, z, create) || a.RecheckHandoff(ctx, z, create, "other-root") {
			t.Fatal("lost workload or changed root")
		}
		other := z.DeepCopy()
		other.Annotations[infra.NodeUIDAnnotation] = "another-node"
		if a.RecheckHandoff(ctx, other, create, root) {
			t.Fatal("replaced node")
		}
		var cm core.ConfigMap
		if err := a.API.Get(ctx, a.Policy, &cm); err != nil {
			t.Fatal(err)
		}
		cm.Data["permits.json"] = "[]"
		if err := a.API.Update(ctx, &cm); err != nil {
			t.Fatal(err)
		}
		if a.RecheckHandoff(ctx, z, create, root) {
			t.Fatal("withdrawn authority")
		}
	}
}

func recheckFixture(t *testing.T, scale bool) (Controller, *infra.ZStackMachine, vm.CreateRecord, string) {
	t.Helper()
	encode := func(v any) string {
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return string(b)
	}
	a, f, p := handoffFixture(scale)
	o := &p.o
	n := f.state.Nodes[o.Create.ID]
	today := meta.Now()
	req := &infra.ZStackClusterRequest{ObjectMeta: meta.ObjectMeta{Name: demo, Namespace: f.Target.Key.Namespace, UID: f.Target.UID, Generation: 2, Finalizers: []string{infra.RequestFinalizer}}}
	a.Owner = webhook.RequestOwner{Principal: "user", PrincipalUID: "user-id", ConnectionID: "connection", PolicyUID: "policy"}
	req.Annotations = map[string]string{infra.RequestOwnerAnnotation: encode(a.Owner)}
	req.Spec.WorkerReplicas = 1
	cluster := &capi.Cluster{ObjectMeta: meta.ObjectMeta{Name: demo, Namespace: f.Target.Key.Namespace, UID: "cluster", Finalizers: []string{"test/hold"}}}
	if !scale {
		req.DeletionTimestamp, cluster.DeletionTimestamp = &today, &today
	}
	machine := &capi.Machine{ObjectMeta: meta.ObjectMeta{Name: "chosen-worker", Namespace: f.Target.Key.Namespace, UID: "owner", DeletionTimestamp: &today, Finalizers: []string{capi.MachineFinalizer}}}
	machine.Spec.InfrastructureRef.Name, machine.Spec.ClusterName = "z", demo
	ctrl := true
	z := &infra.ZStackMachine{ObjectMeta: meta.ObjectMeta{Name: "z", Namespace: f.Target.Key.Namespace, UID: types.UID(o.MachineInfrastructureUID), ResourceVersion: "12", Finalizers: []string{infra.MachineFinalizer}, DeletionTimestamp: &today, OwnerReferences: []meta.OwnerReference{{Kind: machineKind, UID: machine.UID, Name: machine.Name, Controller: &ctrl}}}}
	a.Site = g.Site{Scope: c.Scope{Namespace: f.Target.Key.Namespace, ConnectionID: a.Owner.ConnectionID, Platform: c.ZSvirt, Project: "test"}, AccountUUID: "account"}
	o.Site = a.Site
	o.Create = c.Operation{Action: c.Create, ID: strings.Repeat("a", 32), Binding: c.Binding{ClusterUID: string(cluster.UID), MachineUID: string(machine.UID), Scope: a.Site.Scope, VMUUID: strings.Repeat("b", 32)}}
	o.RequestUID, o.InfrastructureUID, o.TaskID, o.Outcome = string(req.UID), "infra-id", o.Create.ID, c.Completed
	o.NetworkID, o.ImageID = "network", "image"
	z.Spec.NetworkID, z.Spec.ImageID = o.NetworkID, o.ImageID
	z.Spec.ProviderID, z.Status.VMUUID = identity.ProviderID(o.Create.Binding), o.Create.Binding.VMUUID
	d := vm.Delivery{Create: o.Create, Version: p.pair.Grant.Ref.Delivery.Version, ImageID: o.ImageID, NetworkID: o.NetworkID}
	create := vm.CreateRecord{Delivery: d.Version, State: vm.Claimed, Parameters: z.Spec.MachineParameters, Revision: z.ResourceVersion, ConnectionSecret: "link"}
	create.Intent.Operation = o.Create
	raw, err := vm.EncodeCreateRecord(create)
	if err != nil {
		t.Fatal(err)
	}
	z.Annotations = map[string]string{infra.InstanceBindingAnnotation: "original-binding", infra.NodeUIDAnnotation: string(p.pair.Grant.NodeUID), infra.CreateJournalAnnotation: raw}
	f.Binding.ClusterUID, f.Binding.InfrastructureUID = cluster.UID, types.UID(o.InfrastructureUID)
	n.Approval = strings.Repeat("c", 32)
	n.Target.Infrastructure = client.ObjectKeyFromObject(z)
	n.Target.Subject.Delivery = d
	p.pair.Grant.Ref.Delivery, p.pair.Guest.Ref.Delivery = d, d
	f.state = ledger{Ref: f.Target, Binding: f.Binding, Nodes: map[string]progress{o.Create.ID: n}}
	at := time.Now().UTC().Add(-4 * time.Minute)
	p.pair.Guest.ObservedAt, p.pair.Guest.ValidUntil = at.Add(-time.Second), at.Add(time.Minute)
	f.state.Handoffs = map[string]handoff{o.Create.ID: {At: at, Scale: scale, Digest: a.fingerprint(f, p, at)}}
	h := &f.h
	h.ClusterUID, h.InfrastructureUID, h.Revision, h.ApprovalID, h.Until = cluster.UID, f.Binding.InfrastructureUID, "published", "submission", f.ValidUntil
	h.Principal, h.PrincipalUID, h.PolicyUID = a.Owner.Principal, a.Owner.PrincipalUID, a.Owner.PolicyUID
	h.Original.Name, h.Original.Namespace = demo, f.Target.Key.Namespace
	h.Frontend.NetworkID, h.Frontend.AccountUUID = o.NetworkID, o.Site.AccountUUID
	h.Objects = map[string]types.UID{"MachineDeployment/" + demo + "-workers": types.UID(o.PoolUID), "Cluster/" + demo: cluster.UID, "ZStackCluster/" + demo: f.Binding.InfrastructureUID}
	key := func(name string, uid types.UID) meta.ObjectMeta {
		return meta.ObjectMeta{Namespace: a.Policy.Namespace, Name: name, UID: uid}
	}
	cm := func(name string, uid types.UID, k string, v any) *core.ConfigMap {
		return &core.ConfigMap{ObjectMeta: key(name, uid), Data: map[string]string{k: encode(v)}}
	}
	window := policy.Approval{Binding: f.Binding, Scope: a.Site.Scope, ApprovalID: n.Approval, Opens: at.Add(-time.Minute), Closes: f.ValidUntil, ValidUntil: f.ValidUntil, AllowRead: true, AllowCancel: true, AllowStopStart: true, LoadProtected: true}
	target := g.Target{RequestUID: o.RequestUID, InfrastructureUID: o.InfrastructureUID, Create: o.Create, OperationID: vm.RetireOperation(o.Create).ID, RootUUID: o.RootUUID, Action: g.RetireVM}
	permit := g.Permit{Authorization: g.Authorization{Site: o.Site, Target: target, ApprovalID: n.Approval, Capabilities: c.Allowed, ValidUntil: f.ValidUntil}, NetworkID: o.NetworkID, ImageID: o.ImageID}
	id := o.Create.Binding.VMUUID
	a.Policy.Name, a.PolicyUID, a.ResizeUID = "projection", "projection", "resize"
	a.Registration.SecretUID = "registration"
	objects := []client.Object{req, cluster, machine,
		cm(g.EvidenceName, a.EvidenceUID, o.Create.ID, o.Evidence),
		cm(LedgerName, a.CancelUID, string(req.UID), f.state),
		cm(policy.EvidenceName, a.Guest.GuestEvidenceUID, "approval."+string(req.UID), window),
		cm(a.Policy.Name, a.PolicyUID, "permits.json", []g.Permit{permit}),
		&core.Secret{ObjectMeta: key(auto.SecretName, a.Registration.SecretUID), Type: core.SecretTypeOpaque, Data: map[string][]byte{"registration.json": []byte("{}"), "receipts.json": []byte(encode(map[string]any{string(req.UID): h}))}},
		&core.Secret{ObjectMeta: key(cleanup.SecretName, a.Guest.CleanupUID), Type: core.SecretTypeOpaque, Data: map[string][]byte{id + ".grant.json": []byte(encode(p.pair.Grant)), id + ".guest.json": []byte(encode(p.pair.Guest))}},
	}
	if scale {
		md := &capi.MachineDeployment{ObjectMeta: meta.ObjectMeta{Name: "demo-workers", Namespace: f.Target.Key.Namespace, UID: types.UID(o.PoolUID), ResourceVersion: "15"}}
		md.Spec.Replicas = &req.Spec.WorkerReplicas
		owner := pool.Subject{Target: f.Target, Scope: a.Site.Scope, ClusterUID: f.Binding.ClusterUID, InfrastructureUID: f.Binding.InfrastructureUID, PoolUID: md.UID}
		claim := map[string]any{"Owner": owner, "Generation": req.Generation, "From": 2, "To": 1, "Version": "14", "Original": []pool.Member{o.member(), {MachineUID: "kept", VMUUID: "kept-vm", RootVolumeUUID: "kept-disk"}}}
		objects = append(objects, md, cm(pool.LedgerName, a.ResizeUID, string(req.UID), claim))
	}
	scheme := runtime.NewScheme()
	if infra.AddToScheme(scheme) != nil || core.AddToScheme(scheme) != nil || capi.AddToScheme(scheme) != nil {
		t.Fatal("failed to register API types")
	}
	a.API = fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).Build()
	a.Registration.Resolver.Reader, a.Registration.Resolver.SystemNamespace = a.API, a.Policy.Namespace
	a.Guest.API = a.API
	return a, z, create, o.RootUUID
}
