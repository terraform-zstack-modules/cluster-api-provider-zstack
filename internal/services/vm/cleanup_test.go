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

package vm

import (
	"context"
	"errors"
	"testing"
)

type cleanupProbe struct {
	observation           CleanupEvidence
	inspectErr, actionErr error
	actions               []string
}

func (p *cleanupProbe) Inspect(context.Context, Delivery) (CleanupEvidence, error) {
	return p.observation, p.inspectErr
}
func (p *cleanupProbe) Isolate(_ context.Context, d Delivery) error {
	if d != p.observation.Delivery {
		panic("wrong delivery")
	}
	p.actions = append(p.actions, "isolate")
	return p.actionErr
}
func (p *cleanupProbe) Revoke(_ context.Context, d Delivery) error {
	if d != p.observation.Delivery {
		panic("wrong delivery")
	}
	p.actions = append(p.actions, "remove")
	return p.actionErr
}
func TestCleanupRequiresFreshBinding(t *testing.T) {
	const mismatch = "foreign-delivery"
	f := provisionSetup(t)
	if _, err := f.service(t).Provision(t.Context(), f.target, ""); err != nil {
		t.Fatal(err)
	}
	record := f.journal.record
	observed := CleanupEvidence{
		Delivery:  Delivery{Create: record.Intent.Operation, Version: record.Delivery, NetworkID: record.Parameters.NetworkID, ImageID: record.Parameters.ImageID},
		Protected: true, Outcome: BootstrapConsumed, NodeUID: "node", Platform: CopyReadable, Guest: CopyReadable,
	}
	for name, mutate := range map[string]func(*CleanupEvidence){
		"pending":            func(e *CleanupEvidence) { e.Outcome = BootstrapPending },
		"unknown completion": func(e *CleanupEvidence) { e.Outcome = 99 },
		"wrong guest":        func(e *CleanupEvidence) { e.NodeUID = mismatch },
		"unprotected":        func(e *CleanupEvidence) { e.Protected = false },
		"rotated issuance":   func(e *CleanupEvidence) { e.Delivery.Version.ResourceVersion = mismatch },
		"new secret":         func(e *CleanupEvidence) { e.Delivery.Version.SecretUID = mismatch },
		"foreign channel":    func(e *CleanupEvidence) { e.Delivery.Version.Channel = mismatch },
		"foreign operation":  func(e *CleanupEvidence) { e.Delivery.Create.ID = mismatch },
		"foreign VM":         func(e *CleanupEvidence) { e.Delivery.Create.Binding.VMUUID = mismatch },
		"foreign project":    func(e *CleanupEvidence) { e.Delivery.Create.Binding.Scope.Project = mismatch },
		"foreign connection": func(e *CleanupEvidence) { e.Delivery.Create.Binding.Scope.ConnectionID = mismatch },
		"foreign network":    func(e *CleanupEvidence) { e.Delivery.NetworkID = mismatch },
		"foreign image":      func(e *CleanupEvidence) { e.Delivery.ImageID = mismatch },
		"unknown guest":      func(e *CleanupEvidence) { e.Platform, e.Guest = CopyUnreadable, CopyUnknown },
		"unknown platform":   func(e *CleanupEvidence) { e.Platform, e.Guest = CopyUnknown, CopyUnreadable },
	} {
		p := &cleanupProbe{observation: observed}
		mutate(&p.observation)
		service := BootstrapCleanup{Channel: p, Check: func(context.Context) bool { return true }}
		if service.Reconcile(t.Context(), record, "node", false) == CleanupConfirmed || len(p.actions) != 0 {
			t.Error(name)
		}
	}
	for _, failure := range []BootstrapOutcome{BootstrapFailed, BootstrapCredentialExpired} {
		p := &cleanupProbe{observation: observed}
		e := &p.observation
		e.Outcome = failure
		service := BootstrapCleanup{Channel: p, Check: func(context.Context) bool { return true }}
		check := func(want string) {
			t.Helper()
			if got := service.Reconcile(t.Context(), record, "", false); got != want {
				t.Fatalf("got %q, want %q", got, want)
			}
		}
		p.inspectErr = errors.New(sentinel)
		check(CleanupUnverified)
		p.inspectErr = nil
		p.actionErr = errors.New(sentinel)
		check(IsolationFailed)
		p.actionErr = nil
		e.Isolated = true
		check(IsolationPending)
		e.DeliveryStopped = true
		p.actionErr = context.DeadlineExceeded
		check(CleanupFailed)
		e.Platform, e.Guest = CopyUnreadable, CopyUnreadable
		check(IsolationPending)
		e.CredentialsInvalid = true
		check(CleanupConfirmed)
		if len(p.actions) != 3 || p.actions[0] != "isolate" || p.actions[1] != "isolate" || p.actions[2] != "remove" {
			t.Error("unexpected removal sequence")
		}
	}
}

func TestBootstrapRotationDuringClaim(t *testing.T) {
	f := provisionSetup(t)
	bootstrap := newBootstrapFixture()
	service := f.service(t)
	service.Bootstrap = bootstrap.source
	f.journal.afterClaim = func() {
		bootstrap.secret.ResourceVersion = "rotated-revision"
		bootstrap.secret.Data["value"] = []byte("rotated")
	}
	result, err := service.Provision(t.Context(), f.target, "")
	if !errors.Is(err, ErrBootstrapChanged) || result.Submitted || len(f.cloud.creates) != 0 || f.journal.record.State != Rejected || f.journal.record.Delivery.Valid() {
		t.Fatal("rotated issuance crossed an existing claim")
	}
}
