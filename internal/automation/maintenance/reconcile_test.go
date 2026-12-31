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

package maintenance

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	att "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
	gw "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	nv "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/nodeverify"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

func id(n int) string   { return fmt.Sprintf("%032x", n) }
func guid(n int) string { return fmt.Sprintf("19911111-1111-4111-8111-%012x", n) }

type fixture struct {
	operation
	permitValue                                                                Permit
	after                                                                      nv.Target
	state                                                                      reg.CleanupFiles
	stops, starts, reads                                                       int
	sequence                                                                   int
	running, disconnect, lost, interrupted, revoked, probe, accepted, readable bool
}

func setup(t *testing.T, platform c.Platform) *fixture {
	t.Helper()
	scope := c.Scope{Platform: platform, ConnectionID: guid(1), Namespace: "team", Project: "project"}
	op := c.Operation{Binding: c.Binding{Scope: scope, ClusterUID: guid(2), MachineUID: guid(3), VMUUID: id(4)}, ID: id(5), Action: c.Create}
	d := vm.Delivery{Create: op, Version: vm.DeliveryVersion{SecretUID: "original", ResourceVersion: "1", Channel: vm.UserData}, NetworkID: id(6), ImageID: id(7)}
	s := att.Subject{Delivery: d, NodeUID: types.UID(guid(8)), BootID: guid(9), MachineInfrastructureUID: types.UID(guid(10)), Account: id(11), TagUUID: id(12)}
	target := nv.Target{Infrastructure: client.ObjectKey{Namespace: scope.Namespace, Name: "machine"}, Subject: s}
	m := Machine{Original: target, RequestUID: guid(13), InfrastructureUID: guid(14), SingleControlPlane: true}
	w := Window{Machine: m, Opens: time.Now().Add(-time.Minute), Closes: time.Now().Add(time.Hour), ApprovalID: id(15), StopID: id(16), StartID: id(17)}
	p := Permit{Window: w, AllowStopStart: true, LoadProtected: true, OriginalVerified: true, SessionsClosed: true, ValidUntil: time.Now().Add(time.Minute)}
	f := &fixture{permitValue: p, running: true, after: target, interrupted: true, revoked: true, probe: true, accepted: true, sequence: 20}
	f.after.Subject.BootID = guid(18)
	cm := &core.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "operator", Name: LedgerName, UID: "journal"}}
	f.journal = journal{fake.NewClientBuilder().WithObjects(cm).Build(), cm.Namespace, cm.UID}
	f.Resolve = func(context.Context, Machine) (Permit, error) { return f.permitValue, nil }
	f.publish = f.collect
	f.pair = func(context.Context, nv.Target, string) (reg.CleanupFiles, error) { return f.state, nil }
	f.controller = func(context.Context, nv.Target, string) bool { return f.accepted }
	f.execute = f.dispatch
	f.Receipt = func(_ context.Context, target gw.Target) (Receipt, error) {
		power := "Stopped"
		if f.running {
			power = "Running"
		}
		return Receipt{Target: target, TaskID: target.OperationID, ObservedAt: time.Now(), Completed: true, PowerState: power, SessionRevoked: true, InterruptionObserved: f.interrupted}, nil
	}
	f.Recovery = func(context.Context, Record) (Recovery, error) {
		return Recovery{Window: w, Current: f.after, ObservedAt: time.Now(), CredentialsRevoked: f.revoked, ProbePassed: f.probe, ProbeValidUntil: time.Now().Add(time.Minute), ControllerAudit: f.state.Guest.AuditID}, nil
	}
	return f
}

func (f *fixture) dispatch(_ context.Context, cmd gw.Command) (gw.Result, error) {
	target := cmd.Target
	switch target.Action {
	case gw.StopVM:
		f.stops++
		f.running = false
	case gw.StartVM:
		f.starts++
		f.running = true
	case gw.ReadOriginal:
		f.reads++
		want := f.permitValue.target(target.ReadOf)
		if target.Create != want.Create || target.OperationID != want.OperationID || f.disconnect {
			return gw.Result{}, gw.ErrUncertain
		}
		return gw.Result{Outcome: c.Completed, Instance: &c.Instance{Binding: target.Create.Binding, State: c.Present, Running: f.running, Protected: true}}, nil
	default:
		return gw.Result{}, gw.ErrDenied
	}
	if f.lost {
		return gw.Result{}, gw.ErrUncertain
	}
	return gw.Result{Outcome: c.Accepted, TaskID: target.OperationID}, nil
}

func (f *fixture) collect(_ context.Context, target nv.Target) error {
	if f.disconnect {
		return ErrEvidence
	}
	var p reg.CleanupFiles
	a, g := &p.Grant, &p.Guest
	a.Ref.Delivery = target.Subject.Delivery
	a.Ref.Method = "StopStart"
	a.NodeUID = target.Subject.NodeUID
	a.MaintenanceApproved = true
	a.Assurance.BootID = target.Subject.BootID
	g.Ref, g.NodeUID, g.Assurance = a.Ref, a.NodeUID, a.Assurance
	f.sequence++
	g.AuditID = id(f.sequence)
	g.Outcome = wire.Consumed
	g.Protected = true
	g.ObservedAt, g.ValidUntil = time.Now(), time.Now().Add(time.Minute)
	g.PlatformChannel, g.OriginalChannel = wire.Absent, wire.Present
	if f.readable {
		g.PlatformChannel = wire.Present
	}
	if target == f.after {
		g.StopStartVerified, g.CredentialsInvalid, g.OriginalChannel = true, f.revoked, wire.Absent
	}
	f.state = p
	return nil
}

func (f *fixture) expect(t *testing.T, want string, reason error) Record {
	t.Helper()
	// Rebuild from the persisted API state on every iteration.
	op := f.operation
	got, err := op.step(t.Context(), f.permitValue.Machine)
	if got.Phase != want || !errors.Is(err, reason) {
		t.Fatalf("want %s %v got %s %v", want, reason, got.Phase, err)
	}
	return got
}

func TestRecovery(t *testing.T) {
	for _, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
		t.Run(string(platform), func(t *testing.T) {
			f := setup(t, platform)
			f.lost = true
			f.expect(t, Stopping, ErrUnknown)
			other := f.permitValue.Machine
			other.Original.Subject.Delivery.Create.Binding.VMUUID = id(99)
			if _, err := f.step(t.Context(), other); !errors.Is(err, ErrBusy) {
				t.Fatal("second VM entered window")
			}
			f.disconnect = true
			f.expect(t, Stopping, ErrUnknown)
			f.disconnect = false
			f.interrupted = false
			f.expect(t, Stopping, ErrUnknown)
			f.interrupted = true
			f.permitValue.AllowStopStart = false
			f.expect(t, Stopping, ErrDenied)
			f.permitValue.AllowStopStart = true
			f.expect(t, Starting, ErrUnknown)
			f.permitValue.SessionsClosed = false
			f.expect(t, Starting, ErrDenied)
			f.permitValue.SessionsClosed = true
			f.expect(t, Checking, nil)
			original := f.after
			f.after = f.permitValue.Original
			f.expect(t, Checking, ErrEvidence)
			f.after = original
			f.after.Subject.NodeUID = "other"
			f.expect(t, Checking, ErrEvidence)
			f.after = original
			f.revoked = false
			f.expect(t, Checking, ErrEvidence)
			f.revoked = true
			f.disconnect = true
			f.expect(t, Checking, ErrEvidence)
			f.disconnect = false
			f.readable = true
			f.expect(t, Checking, ErrEvidence)
			f.readable = false
			f.expect(t, Checking, nil)
			f.accepted = false
			f.expect(t, Checking, ErrEvidence)
			f.accepted = true
			f.probe = false
			f.expect(t, Checking, ErrEvidence)
			f.probe = true
			j := f.expect(t, Complete, nil)
			f.expect(t, Complete, nil)
			if !j.InterruptionObserved || j.NewBootID != original.Subject.BootID || j.AfterAudit == j.BeforeAudit || f.stops != 1 || f.starts != 1 || f.reads < 2 {
				t.Fatal("missing evidence or repeated action")
			}
		})
	}
}

func TestFences(t *testing.T) {
	for name, change := range map[string]func(*Permit){
		"load":        func(p *Permit) { p.LoadProtected = false },
		"session":     func(p *Permit) { p.SessionsClosed = false },
		"expired":     func(p *Permit) { p.Closes = time.Now().Add(-time.Second) },
		"early":       func(p *Permit) { p.Opens = time.Now().Add(time.Minute) },
		"identity":    func(p *Permit) { p.OriginalVerified = false },
		"same intent": func(p *Permit) { p.StartID = p.StopID },
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t, c.Cloud)
			change(&f.permitValue)
			f.expect(t, "", ErrDenied)
			if f.starts != 0 || f.stops != 0 {
				t.Fatal("write before approval")
			}
		})
	}
	f := setup(t, c.Cloud)
	f.readable = true
	f.expect(t, "", ErrEvidence)
	f.readable = false
	old := f.publish
	f.publish = func(ctx context.Context, t nv.Target) error {
		err := old(ctx, t)
		f.state.Guest.Outcome = wire.Pending
		return err
	}
	f.expect(t, "", ErrEvidence)
	f.publish = old
	f.expect(t, Stopping, nil)
	f.permitValue.RequestUID = guid(99)
	f.expect(t, "", ErrDenied)
}

func TestWithdrawnReceiptNeedsFreshChallenge(t *testing.T) {
	for _, bad := range []string{"same-audit", "same-challenge", "old-observation", "fresh"} {
		t.Run(bad, func(t *testing.T) {
			f := setup(t, c.Cloud)
			f.expect(t, Stopping, nil)
			f.expect(t, Starting, nil)
			f.expect(t, Checking, nil)
			old := f.expect(t, Checking, nil)
			f.state.Grant.Assurance.CollectionID = id(70)
			f.state.Guest.Assurance = f.state.Grant.Assurance
			prior := f.state
			recoverLive := f.Recovery
			f.Recovery = func(ctx context.Context, j Record) (Recovery, error) {
				live, err := recoverLive(ctx, j)
				live.AuditWithdrawn = j.AfterAudit == old.AfterAudit
				if live.AuditWithdrawn {
					live.ControllerAudit = ""
				}
				return live, err
			}
			f.publish = func(ctx context.Context, target nv.Target) error {
				if err := f.collect(ctx, target); err != nil {
					return err
				}
				f.state.Grant.Assurance.CollectionID = id(71)
				switch bad {
				case "same-audit":
					f.state.Guest.AuditID = old.AfterAudit
				case "same-challenge":
					f.state.Grant.Assurance = prior.Grant.Assurance
				case "old-observation":
					f.state.Guest.ObservedAt = prior.Guest.ObservedAt
				}
				f.state.Guest.Assurance = f.state.Grant.Assurance
				return nil
			}
			seq := f.sequence
			if bad != "fresh" {
				if j := f.expect(t, Checking, ErrEvidence); j.AfterAudit != old.AfterAudit || f.sequence != seq+1 {
					t.Fatal("did not challenge again or changed the ledger on invalid evidence")
				}
				return
			}
			next := f.expect(t, Checking, nil)
			if next.AfterAudit == old.AfterAudit || next.NewBootID != old.NewBootID || f.sequence != seq+1 {
				t.Fatal("no independent audit")
			}
			f.accepted = false
			f.expect(t, Checking, ErrEvidence)
			f.accepted = true
			f.expect(t, Complete, nil)
			f.expect(t, Complete, nil)
			if f.stops != 1 || f.starts != 1 || f.sequence != seq+1 {
				t.Fatal("reopened maintenance")
			}
		})
	}
}
