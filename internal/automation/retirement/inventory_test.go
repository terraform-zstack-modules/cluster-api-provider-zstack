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

package retirement

import (
	"context"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/nodeverify"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/registration"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
)

type authority struct {
	Snapshot
	failSeal                           bool
	history                            registration.History
	writes                             []Phase
	revoked, revokeAtDispatch, expired bool
}

func (a *authority) Observe(context.Context, approval.Target) (Snapshot, error) {
	if a.revoked {
		return Snapshot{}, ErrDenied
	}
	a.revoked = a.revokeAtDispatch
	return a.Snapshot, nil
}
func (a *authority) RecordHandoff(_ context.Context, s Snapshot) error {
	if a.failSeal || s.Revision != a.Revision {
		return ErrUnknown
	}
	a.Revision += "-sealed"
	return nil
}
func TestHandoffMustCommitBeforeClusterDelete(t *testing.T) {
	a, r := fixture(t)
	a.Machines[operation] = safe(a.Machines[operation])
	a.failSeal = true
	if _, err := r.Reconcile(t.Context(), a.Target); err == nil || r.API.Get(t.Context(), a.Target.Key, &capi.Cluster{}) != nil {
		t.Fatal("uncertain seal released cluster")
	}
	a.failSeal = false
	if phase, err := r.Reconcile(t.Context(), a.Target); err != nil || phase != Delete {
		t.Fatalf("own ledger update blocked deletion: %v %v", phase, err)
	}
}
func (a *authority) Apply(_ context.Context, w Work) error {
	a.writes = append(a.writes, w.Phase)
	return nil
}
func (a *authority) ReadOriginal(context.Context, approval.Target) (registration.History, error) {
	return a.history, nil
}
func (a *authority) Withdraw(context.Context, approval.Target, string) error { return ErrDenied }
func (a *authority) Publish(context.Context, nodeverify.Target) error {
	a.writes = append(a.writes, Collect)
	return nil
}
func (a *authority) Check(nodeverify.Target) reg.ConfirmCleanup {
	return func(_ context.Context, f reg.CleanupFiles) bool {
		return !a.expired && time.Now().Before(f.Guest.ValidUntil)
	}
}

const declaration = "digest"
const operation = "11111111111111111111111111111111"

func fixture(t *testing.T) (*authority, Reconciler) {
	g := NewWithT(t)
	scheme := runtime.NewScheme()
	g.Expect(infra.AddToScheme(scheme)).To(Succeed())
	g.Expect(capi.AddToScheme(scheme)).To(Succeed())
	now := meta.Now()
	req := &infra.ZStackClusterRequest{ObjectMeta: meta.ObjectMeta{Name: "demo", Namespace: "team", UID: "request", Finalizers: []string{infra.RequestFinalizer}, DeletionTimestamp: &now,
		Annotations: map[string]string{infra.RequestOwnerAnnotation: `{"principal":"member","connectionID":"id","policyUID":"policy"}`}}}
	cluster := &capi.Cluster{ObjectMeta: meta.ObjectMeta{Name: req.Name, Namespace: req.Namespace, UID: "cluster", Annotations: map[string]string{delivery + "request": declaration}}}
	cluster.Spec.InfrastructureRef = capi.ContractVersionedObjectReference{Name: req.Name, Kind: "ZStackCluster", APIGroup: infra.GroupVersion.Group}
	z := &infra.ZStackCluster{ObjectMeta: meta.ObjectMeta{Name: req.Name, Namespace: req.Namespace, UID: "zcluster", Annotations: map[string]string{delivery + "request": declaration, delivery + "cluster": string(cluster.UID)}}}
	z.Spec.Project = "demo"
	z.Spec.NetworkID = "network"
	z.Spec.Platform = infra.PlatformCloud
	key := client.ObjectKeyFromObject(req)
	ref := approval.Target{Key: key, UID: req.UID}
	owner, e := webhook.ReadRequestOwner(req)
	g.Expect(e).NotTo(HaveOccurred())
	h := registration.History{Target: ref, Principal: owner.Principal, PolicyUID: owner.PolicyUID, Declaration: declaration, ClusterUID: cluster.UID, InfrastructureUID: z.UID, Objects: map[string]types.UID{"Cluster/" + req.Name: cluster.UID, "ZStackCluster/" + req.Name: z.UID}}
	h.Original.Name = req.Name
	h.Original.Namespace = req.Namespace
	h.Frontend.Site = lease.Site{Platform: c.Cloud, ConnectionID: owner.ConnectionID, Project: z.Spec.Project, NetworkID: z.Spec.NetworkID, AccountUUID: "account"}
	b := c.Binding{Scope: c.Scope{Namespace: req.Namespace, Platform: c.Cloud, Project: z.Spec.Project, ConnectionID: owner.ConnectionID}, ClusterUID: string(cluster.UID), MachineUID: "machine", VMUUID: strings.Repeat("a", 32)}
	op := c.Operation{Binding: b, Action: c.Create, ID: operation}
	o := Original{Create: op, InfrastructureUID: "zmachine", ImageID: "image", Task: operation}
	m := Machine{Original: o, Receipt: c.NewReceipt(c.Completed, o.Task, c.NoFailure), Inventory: c.RecycleTarget{Binding: b, RootVolumeUUID: "disk", ImageID: o.ImageID, State: c.Present}}
	s := &m.Target.Subject
	s.Delivery = vm.Delivery{Create: op, ImageID: o.ImageID, NetworkID: z.Spec.NetworkID}
	s.Account = h.Frontend.AccountUUID
	s.BootID = "boot"
	s.NodeUID = "node"
	s.MachineInfrastructureUID = o.InfrastructureUID
	snap := Snapshot{Target: ref, Owner: owner, Binding: lease.Binding{RequestUID: req.UID, ClusterUID: cluster.UID, InfrastructureUID: z.UID},
		Revision: "rev", Fenced: true, HistoryComplete: true, SubmissionSettled: true, ExternalPreserved: true, Unexplained: new(int),
		ValidUntil: time.Now().Add(time.Minute), Originals: []Original{o}, Machines: map[string]Machine{operation: m}}
	a := &authority{Snapshot: snap, history: h}
	api := fake.NewClientBuilder().WithScheme(scheme).WithObjects(req, cluster, z).Build()
	return a, Reconciler{Source: a, Journal: a, Publisher: a, API: api}
}

func safe(m Machine) Machine {
	s := m.Target.Subject
	f := new(reg.CleanupFiles)
	f.Grant.Cancel = true
	f.Grant.FullRead = true
	f.Grant.NodeUID = s.NodeUID
	f.Grant.Assurance.BootID = s.BootID
	f.Grant.Ref = reg.CleanupReference{Delivery: s.Delivery, MachineInfrastructureUID: s.MachineInfrastructureUID}
	f.Guest.Assurance = f.Grant.Assurance
	f.Guest.Ref = f.Grant.Ref
	f.Guest.NodeUID = s.NodeUID
	f.Guest.ValidUntil = time.Now().Add(time.Minute)
	f.Grant.ValidUntil = f.Guest.ValidUntil
	f.Guest.PlatformChannel = wire.Absent
	f.Guest.OriginalChannel = wire.Absent
	f.Guest.Isolated = true
	f.Guest.DeliveryStopped = true
	f.Guest.CredentialsInvalid = true
	f.Guest.Protected = true
	m.Evidence = f
	m.Drained = true
	m.Isolated = true
	m.TrustRevoked = true
	m.MemberAbsent = true
	return m
}

func TestCancellation(t *testing.T) {
	a, r := fixture(t)
	g := NewWithT(t)
	m := a.Machines[operation]
	step := func(want Phase) {
		t.Helper()
		a.Machines[operation] = m
		phase, e := r.Reconcile(t.Context(), a.Target)
		g.Expect(e).NotTo(HaveOccurred())
		g.Expect(phase).To(Equal(want))
	}
	old := m.Receipt
	m.Receipt = c.NewReceipt(c.Unknown, operation, c.Timeout)
	step(Waiting)
	g.Expect(a.writes).To(BeEmpty())
	m.Receipt = old
	step(Drain)
	m.Drained = true
	step(Detach)
	m.MemberAbsent = true
	step(Isolate)
	m.Isolated = true
	step(Revoke)
	m.TrustRevoked = true
	step(Collect)
	m = safe(m)
	m.Evidence.Guest.ValidUntil = time.Now()
	step(Collect)
	for _, change := range []func(*reg.CleanupFiles){
		func(f *reg.CleanupFiles) { f.Guest.DeliveryStopped = false },
		func(f *reg.CleanupFiles) { f.Guest.Isolated = false },
		func(f *reg.CleanupFiles) { f.Guest.CredentialsInvalid = false },
		func(f *reg.CleanupFiles) { f.Guest.PlatformChannel = wire.Present },
		func(f *reg.CleanupFiles) { f.Guest.OriginalChannel = wire.Present },
	} {
		m = safe(m)
		change(m.Evidence)
		step(Clear)
		g.Expect(r.API.Get(t.Context(), a.Target.Key, &capi.Cluster{})).To(Succeed())
	}
	m = safe(m)
	step(Delete)
	step(Recycle)
	g.Expect(a.writes[:6]).To(Equal([]Phase{Drain, Detach, Isolate, Revoke, Collect, Collect}))
}

func TestHandoffMargin(t *testing.T) {
	a, r := fixture(t)
	m := safe(a.Machines[operation])
	if !HandoffReady(m.Evidence, a.ValidUntil) || HandoffReady(m.Evidence, time.Now().Add(time.Second)) {
		t.Fatal("window")
	}
	m.Evidence.Guest.ValidUntil = time.Now().Add(time.Second)
	a.Machines[operation] = m
	phase, err := r.Reconcile(t.Context(), a.Target)
	if err != nil || phase != Collect || len(a.writes) != 1 || a.writes[0] != Collect {
		t.Fatal("near expiry did not recollect")
	}
	var cluster capi.Cluster
	if r.API.Get(t.Context(), a.Target.Key, &cluster) != nil || cluster.DeletionTimestamp != nil {
		t.Fatal("started deletion")
	}
}

func TestRevocation(t *testing.T) {
	a, r := fixture(t)
	g := NewWithT(t)
	a.revokeAtDispatch = true
	phase, err := r.Reconcile(t.Context(), a.Target)
	g.Expect(phase).To(Equal(Blocked))
	g.Expect(err).To(MatchError(ErrDenied))
	g.Expect(a.writes).To(BeEmpty())
}

type reader struct{ target gateway.Target }

func (r *reader) Execute(_ context.Context, cmd gateway.Command) (gateway.Result, error) {
	r.target = cmd.Target
	return gateway.Result{Outcome: c.Completed}, nil
}

func TestAllHistory(t *testing.T) {
	a, _ := fixture(t)
	g := NewWithT(t)
	m := safe(a.Machines[operation])
	claim := vm.RetireClaim{Operation: vm.RetireOperation(m.Create), RootVolumeUUID: m.Inventory.RootVolumeUUID}
	m.Claim = &claim
	m.Inventory.State = c.InRecycleBin
	scope := m.Create.Binding.Scope
	check := func(v Machine) bool { a.Machines[operation] = v; return a.accounted(scope) && a.retired() }
	g.Expect(check(m)).To(BeTrue())
	reader := new(reader)
	decode := func(gateway.Result) *c.RecycleTarget { return &m.Inventory }
	got, e := Confirm(t.Context(), reader, decode, a.Binding, m.Original, claim)
	g.Expect(e).NotTo(HaveOccurred())
	g.Expect(got).To(Equal(m.Inventory))
	g.Expect(reader.target.Action).To(Equal(gateway.ReadOriginal))
	g.Expect(reader.target.ReadOf).To(Equal(gateway.RetireVM))
	for _, change := range []func(*c.RecycleTarget){
		func(v *c.RecycleTarget) { v.RootVolumeUUID = "other" },
		func(v *c.RecycleTarget) { v.Binding.MachineUID = "other" },
		func(v *c.RecycleTarget) { v.ImageID = "foreign" },
		func(v *c.RecycleTarget) { v.State = c.ConfirmedRemoved },
	} {
		saved := m.Inventory
		change(&m.Inventory)
		_, err := Confirm(t.Context(), reader, decode, a.Binding, m.Original, claim)
		g.Expect(err).To(MatchError(ErrUnknown))
		g.Expect(check(m)).To(BeFalse())
		m.Inventory = saved
	}
	a.Originals = append(a.Originals, m.Original)
	g.Expect(check(m)).To(BeFalse())
}

func TestNodeMustBeRegisteredBeforeDrain(t *testing.T) {
	a, r := fixture(t)
	m := a.Machines[operation]
	m.Target.Subject.NodeUID = ""
	a.Machines[operation] = m
	g := NewWithT(t)
	phase, e := r.Reconcile(t.Context(), a.Target)
	g.Expect(phase).To(Equal(Blocked))
	g.Expect(e).To(MatchError(ErrDenied))
	g.Expect(a.writes).To(BeEmpty())
}
