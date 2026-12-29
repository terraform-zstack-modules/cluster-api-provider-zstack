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

package cleanup

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	a "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
	nv "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/nodeverify"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/task"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

const (
	boot     = "01234567-89ab-cdef-0123-456789abcdef"
	previous = "01234567-89ab-cdef-0123-456789abcdee"
)

func code(n int) string { return fmt.Sprintf("%032x", n) }

type fixture struct {
	Publisher
	auth    map[nv.Target]Policy
	targets []nv.Target
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{auth: map[nv.Target]Policy{}}
	f.SecretUID = "fixed"
	f.Namespace = "operator"
	f.Resolve = func(_ context.Context, t nv.Target) (Policy, error) {
		g, ok := f.auth[t]
		if !ok {
			return Policy{}, ErrDenied
		}
		return g, nil
	}
	scheme := runtime.NewScheme()
	if core.AddToScheme(scheme) != nil || infra.AddToScheme(scheme) != nil {
		t.Fatal("scheme")
	}
	secret := &core.Secret{ObjectMeta: meta.ObjectMeta{UID: f.SecretUID, Namespace: f.Namespace, Name: SecretName}, Type: core.SecretTypeOpaque}
	api := fake.NewClientBuilder().WithScheme(scheme).WithObjects(secret)
	for i, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
		scope := c.Scope{Platform: platform, Namespace: string(platform), ConnectionID: "connection", Project: "project"}
		op := c.Operation{Binding: c.Binding{Scope: scope, ClusterUID: "cluster-" + scope.Namespace, MachineUID: "machine", VMUUID: code(i + 1)}, Action: c.Create, ID: code(10 + i)}
		d := vm.Delivery{Create: op, Version: vm.DeliveryVersion{SecretUID: "original", ResourceVersion: "v1", Channel: vm.UserData}, NetworkID: code(30), ImageID: code(31)}
		s := a.Subject{Delivery: d, MachineInfrastructureUID: types.UID("infra-" + scope.Namespace), Account: code(34), TagUUID: code(90), NodeUID: "node", BootID: boot}
		z := &infra.ZStackMachine{ObjectMeta: meta.ObjectMeta{Name: "same-machine-name", Namespace: scope.Namespace, UID: s.MachineInfrastructureUID, Finalizers: []string{infra.MachineFinalizer}}}
		z.Spec.ImageID, z.Spec.NetworkID = d.ImageID, d.NetworkID
		raw, err := vm.EncodeCreateRecord(vm.CreateRecord{Intent: task.Intent{Operation: op}, State: vm.Claimed, Parameters: z.Spec.MachineParameters, ConnectionSecret: "login", Delivery: d.Version})
		if err != nil {
			t.Fatal(err)
		}
		z.Annotations = map[string]string{infra.NodeUIDAnnotation: string(s.NodeUID), infra.InstanceBindingAnnotation: "protected", infra.CreateJournalAnnotation: raw}
		api.WithObjects(z)
		target := nv.Target{Subject: s, Infrastructure: client.ObjectKeyFromObject(z)}
		expiry := time.Now().UTC().Add(time.Minute)
		grant := nv.Grant{Target: target, Mode: nv.Registered, Operation: op, Receipt: c.NewReceipt(c.Completed, op.ID, c.NoFailure), OriginalTaskID: op.ID, Revision: "r1", SystemUID: "system", ValidUntil: expiry, Access: "Gateway", ConnectionSecret: "login", FullRead: true}
		f.auth[target] = Policy{Grant: grant, ServerVersion: []string{"5.7.0", "1.2.0"}[i], Method: "StopStart", ValidUntil: expiry, AllowRemove: true}
		f.targets = append(f.targets, target)
	}
	f.API = api.Build()
	return f
}

func (f *fixture) measure(n int, edit func(*nv.Observation)) func(context.Context, nv.Target) (nv.Observation, error) {
	return func(_ context.Context, t nv.Target) (nv.Observation, error) {
		g := f.auth[t].Grant
		now := time.Now().UTC()
		o := nv.Observation{Mode: g.Mode, AuditID: code(n), Revision: g.Revision, Subject: t.Subject, Outcome: wire.Consumed,
			Platform: vm.CopyReadable, Guest: vm.CopyReadable, ObservedAt: now, ValidUntil: now.Add(30 * time.Second)}
		if edit != nil {
			edit(&o)
		}
		return o, nil
	}
}

func (f *fixture) read(t *testing.T, ref nv.Target) reg.CleanupFiles {
	t.Helper()
	v, e := f.load(t.Context(), ref.Subject.Delivery.Create.Binding.VMUUID)
	if e != nil {
		t.Fatal(e)
	}
	return v.pair
}

func TestConcurrentRefreshAndRestart(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	done := make(chan error, 2)
	for i, target := range f.targets {
		go func() { done <- f.publish(ctx, target, f.measure(i+101, nil)) }()
	}
	for range f.targets {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	for _, target := range f.targets {
		pair := f.read(t, target)
		if pair.Grant.Ref.Delivery != target.Subject.Delivery || pair.Guest.OriginalChannel != wire.Present || !f.Check(target)(ctx, pair) {
			t.Fatal("lost publication")
		}
	}
	ref := f.targets[0]
	first := f.read(t, ref)
	if f.Check(f.targets[1])(ctx, first) {
		t.Fatal("cross-cluster collision")
	}
	if err := f.publish(ctx, ref, f.measure(120, func(o *nv.Observation) { o.Guest = vm.CopyUnknown })); !errors.Is(err, ErrUnknown) {
		t.Fatal(err)
	}
	if f.Check(ref)(ctx, first) || first != f.read(t, ref) {
		t.Fatal("old file still accepted or rewritten")
	}
	restarted := f.Publisher
	if err := restarted.publish(ctx, ref, f.measure(130, nil)); err != nil {
		t.Fatal(err)
	}
	if restarted.Check(ref)(ctx, first) {
		t.Fatal("late mount")
	}
	second := f.read(t, ref)
	if first.Grant.Assurance == second.Grant.Assurance || !restarted.Check(ref)(ctx, second) {
		t.Fatal("no fresh challenge")
	}
	if err := restarted.publish(ctx, ref, f.measure(130, nil)); !errors.Is(err, ErrConflict) {
		t.Fatal("duplicate audit", err)
	}
}

func TestPolicyAndObservationFences(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	ref := f.targets[0]
	for name, mut := range map[string]func(*nv.Observation){
		"enhanced":         func(o *nv.Observation) { o.Mode = nv.Enhanced },
		"stale":            func(o *nv.Observation) { o.ObservedAt = o.ObservedAt.Add(-time.Minute) },
		"expired":          func(o *nv.Observation) { o.ValidUntil = o.ObservedAt },
		"old boot":         func(o *nv.Observation) { o.Subject.BootID = previous },
		"wrong node":       func(o *nv.Observation) { o.Subject.NodeUID = "other" },
		"revision":         func(o *nv.Observation) { o.Revision = "stale" },
		"unknown platform": func(o *nv.Observation) { o.Platform = vm.CopyUnknown },
		"unapproved stop":  func(o *nv.Observation) { o.Guest = vm.CopyUnreadable },
	} {
		if err := f.publish(ctx, ref, f.measure(100, mut)); !errors.Is(err, ErrUnknown) {
			t.Errorf("%s: %v", name, err)
		}
	}
	policy := f.auth[ref]
	policy.StopStartVerified = true
	policy.PreviousBootID = previous
	policy.MaintenanceApproved = true
	f.auth[ref] = policy
	if err := f.publish(ctx, ref, f.measure(101, func(o *nv.Observation) { o.Platform, o.Guest = vm.CopyUnreadable, vm.CopyUnreadable })); err != nil {
		t.Fatal(err)
	}
	old := f.read(t, ref)
	if old.Guest.OriginalChannel != wire.Absent || old.Guest.PlatformChannel != wire.Absent || !f.Check(ref)(ctx, old) {
		t.Fatal("valid stop/start rejected")
	}
	err := f.publish(ctx, ref, f.measure(102, func(*nv.Observation) { delete(f.auth, ref) }))
	if !errors.Is(err, ErrDenied) || f.Check(ref)(ctx, old) || f.read(t, ref) != old {
		t.Fatal("revocation")
	}
	policy.Grant.OriginalTaskID = code(200)
	f.auth[ref] = policy
	if err = f.publish(ctx, ref, f.measure(103, nil)); !errors.Is(err, ErrDenied) {
		t.Fatal("untrusted receipt")
	}
}

func TestOversizeAtomic(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	ref := f.targets[0]
	v, err := f.load(ctx, ref.Subject.Delivery.Create.Binding.VMUUID)
	if err != nil {
		t.Fatal(err)
	}
	v.secret.Data["foreign"] = []byte(strings.Repeat("x", core.MaxSecretSize-1))
	if err = f.API.Update(ctx, &v.secret); err != nil {
		t.Fatal(err)
	}
	if err = f.publish(ctx, ref, f.measure(101, nil)); !errors.Is(err, ErrCapacity) {
		t.Fatal(err)
	}
	after, err := f.load(ctx, v.vm)
	if err != nil || after.secret.ResourceVersion != v.secret.ResourceVersion || len(after.secret.Data["foreign"]) != core.MaxSecretSize-1 {
		t.Fatal("truncated volume")
	}
}

func TestApprovedCancellationBeforeDeletion(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	ref := f.targets[0]
	policy := f.auth[ref]
	policy.Cancel = true
	policy.AllowIsolate = true
	policy.IsolationAccepted = true
	f.auth[ref] = policy
	if err := f.publish(ctx, ref, f.measure(110, nil)); err != nil {
		t.Fatal(err)
	}
	before := f.read(t, ref)
	var z infra.ZStackMachine
	if f.API.Get(ctx, ref.Infrastructure, &z) != nil || f.API.Delete(ctx, &z) != nil {
		t.Fatal("mark deleting")
	}
	if !f.Check(ref)(ctx, before) {
		t.Fatal("lost protected cancellation observation")
	}
	if err := f.publish(ctx, ref, f.measure(111, nil)); !errors.Is(err, ErrDenied) {
		t.Fatal("created a new proof after termination")
	}
	policy.IsolationAccepted = false
	f.auth[ref] = policy
	if f.Check(ref)(ctx, before) {
		t.Fatal("stale isolation accepted")
	}
}

func TestSlowProjectionAndUnregisteredNode(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	ref := f.targets[0]
	if err := f.publish(ctx, ref, f.measure(111, func(o *nv.Observation) { o.ValidUntil = o.ObservedAt.Add(500 * time.Millisecond) })); err != nil {
		t.Fatal(err)
	}
	pair := f.read(t, ref)
	timer := time.NewTimer(time.Until(pair.Guest.ValidUntil))
	defer timer.Stop()
	<-timer.C
	if f.Check(ref)(ctx, pair) {
		t.Fatal("expired file accepted")
	}
	if err := f.publish(ctx, ref, f.measure(112, func(o *nv.Observation) { o.ObservedAt = pair.Guest.ObservedAt })); !errors.Is(err, ErrUnknown) {
		t.Fatal("extended old observation")
	}
	if f.read(t, ref) != pair {
		t.Fatal("expired evidence lost")
	}
	var z infra.ZStackMachine
	if f.API.Get(ctx, ref.Infrastructure, &z) != nil {
		t.Fatal("read VM")
	}
	delete(z.Annotations, infra.NodeUIDAnnotation)
	if f.API.Update(ctx, &z) != nil {
		t.Fatal("clear node pin")
	}
	if err := f.publish(ctx, ref, f.measure(113, nil)); !errors.Is(err, ErrDenied) {
		t.Fatal("unregistered VM")
	}
}

func TestLateCollectionCannotReplaceNewerPair(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	ref := f.targets[0]
	start := make(chan struct{})
	resume := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- f.publish(ctx, ref, f.measure(121, func(*nv.Observation) { close(start); <-resume })) }()
	select {
	case <-start:
	case err := <-done:
		t.Fatal(err)
	}
	err := f.publish(ctx, ref, f.measure(122, nil))
	close(resume)
	if err != nil {
		t.Fatal(err)
	}
	if err = <-done; !errors.Is(err, ErrConflict) {
		t.Fatal("stale collection", err)
	}
	pair := f.read(t, ref)
	if pair.Guest.AuditID != code(122) || !f.Check(ref)(ctx, pair) {
		t.Fatal("late update overwrote current proof")
	}
}
