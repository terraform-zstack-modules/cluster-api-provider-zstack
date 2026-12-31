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
	"encoding/json"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/cleanup"
	gw "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	nv "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/nodeverify"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
)

func TestPendingRemovalKeepsCurrentCollection(t *testing.T) {
	for _, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
		t.Run(string(platform), func(t *testing.T) {
			f := setup(t, platform)
			f.readable = true
			f.expect(t, "", ErrEvidence)
			a, g := &f.state.Grant, &f.state.Guest
			a.FullRead, a.AllowRemove, a.ValidUntil = true, true, g.ValidUntil
			a.Assurance.CollectionID = id(70)
			g.Assurance = a.Assurance
			original := f.state
			// Even after removal the mounted pair must not authorize a stop.
			f.readable = false
			for range 3 {
				f.expect(t, "", ErrEvidence)
				if f.state != original || f.sequence != 21 || f.stops != 0 {
					t.Fatal("replaced active removal evidence or stopped early")
				}
			}
			g.ValidUntil = time.Now().Add(-time.Second)
			j := f.expect(t, Stopping, nil)
			if f.stops != 1 || f.sequence != 22 || j.BeforeAudit == original.Guest.AuditID {
				t.Fatal("expected a fresh challenge after expiry")
			}
		})
	}
}

func TestStopRejectsReplacedCollection(t *testing.T) {
	f := setup(t, c.Cloud)
	published := false
	f.publish = func(ctx context.Context, target nv.Target) error {
		published = true
		return f.collect(ctx, target)
	}
	reads := 0
	f.pair = func(context.Context, nv.Target, string) (reg.CleanupFiles, error) {
		p := f.state
		if published {
			reads++
			p.Grant.Assurance.CollectionID = id(70 + reads)
			p.Guest.Assurance = p.Grant.Assurance
		}
		return p, nil
	}
	f.unclaimed = func(_ context.Context, target gw.Target) bool { return target == f.permitValue.target(gw.StopVM) }
	f.expect(t, "", ErrEvidence)
	if f.stops != 0 {
		t.Fatal("stop authorized across two collections")
	}
	prior := f.state.Guest.AuditID
	f.pair = func(context.Context, nv.Target, string) (reg.CleanupFiles, error) { return f.state, nil }
	j := f.expect(t, Stopping, nil)
	if f.stops != 1 || j.BeforeAudit == prior {
		t.Fatal("retry reused rejected collection")
	}
}

func TestStopRejectsPriorEvidence(t *testing.T) {
	f := setup(t, c.Cloud)
	target := f.permitValue.Original
	if err := f.collect(t.Context(), target); err != nil {
		t.Fatal(err)
	}
	earlier := f.state
	if err := f.collect(t.Context(), target); err != nil {
		t.Fatal(err)
	}
	f.publish = func(context.Context, nv.Target) error { f.state = earlier; return nil }
	f.expect(t, "", ErrEvidence)
	if f.stops != 0 {
		t.Fatal("stop from previous evidence")
	}
}

func TestStopRejectsReplayedIDs(t *testing.T) {
	for _, name := range []string{"audit", "collection"} {
		t.Run(name, func(t *testing.T) {
			f := setup(t, c.Cloud)
			if err := f.collect(t.Context(), f.permitValue.Original); err != nil {
				t.Fatal(err)
			}
			f.state.Grant.Assurance.CollectionID = id(70)
			f.state.Guest.Assurance = f.state.Grant.Assurance
			prior := f.state
			f.publish = func(ctx context.Context, target nv.Target) error {
				if err := f.collect(ctx, target); err != nil {
					return err
				}
				if name == "audit" {
					f.state.Guest.AuditID = prior.Guest.AuditID
					f.state.Grant.Assurance.CollectionID = id(71)
				} else {
					f.state.Grant.Assurance.CollectionID = prior.Grant.Assurance.CollectionID
				}
				f.state.Guest.Assurance = f.state.Grant.Assurance
				return nil
			}
			f.expect(t, "", ErrEvidence)
			if f.stops != 0 {
				t.Fatal("replayed identity allowed stop")
			}
		})
	}
}

func TestPairResolvesOnce(t *testing.T) {
	f := setup(t, c.Cloud)
	target := f.after
	if err := f.collect(t.Context(), target); err != nil {
		t.Fatal(err)
	}
	secret := &core.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "operator", Name: cleanup.SecretName, UID: "one"}, Data: map[string][]byte{}}
	for key, value := range map[string]any{".grant.json": f.state.Grant, ".guest.json": f.state.Guest} {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		secret.Data[target.Subject.Delivery.Create.Binding.VMUUID+key] = data
	}
	calls := 0
	previous := f.permitValue.Original.Subject.BootID
	f.Publisher = cleanup.Publisher{Namespace: secret.Namespace, SecretUID: secret.UID, API: fake.NewClientBuilder().WithObjects(secret).Build(), Resolve: func(context.Context, nv.Target) (cleanup.Policy, error) {
		calls++
		return cleanup.Policy{PreviousBootID: previous}, nil
	}}
	if _, err := f.files(t.Context(), target, previous); err != ErrEvidence || calls != 1 {
		t.Fatalf("incomplete policy must fail after one live resolution, got %d calls, %v", calls, err)
	}
}

func TestRecoveryPinsBootAndRejectsReplayedAudit(t *testing.T) {
	for _, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
		t.Run(string(platform), func(t *testing.T) {
			f := setup(t, platform)
			f.expect(t, Stopping, nil)
			f.expect(t, Starting, nil)
			f.expect(t, Checking, nil)
			j := f.expect(t, Checking, nil)
			for _, mutate := range []func(*Record){
				func(r *Record) { r.NewBootID = "" },
				func(r *Record) { r.AfterAudit = "" },
				func(r *Record) { r.AfterAudit = r.BeforeAudit },
				func(r *Record) { r.NewBootID = r.Original.Subject.BootID },
				func(r *Record) { r.Verified = time.Now() },
			} {
				bad := j
				mutate(&bad)
				if bad.Valid() {
					t.Errorf("accepted inconsistent recovery record")
				}
			}
			f.after.Subject.BootID = guid(72)
			f.expect(t, Checking, ErrEvidence)
			f.after.Subject.BootID = j.NewBootID
			f.state.Guest.ValidUntil = time.Now().Add(-time.Second)
			f.publish = func(ctx context.Context, t nv.Target) error {
				err := f.collect(ctx, t)
				f.state.Guest.AuditID = j.AfterAudit
				return err
			}
			f.expect(t, Checking, ErrEvidence)
			f.publish = f.collect
			f.state.Guest.ValidUntil = time.Now().Add(-time.Second)
			f.expect(t, Checking, nil)
			f.expect(t, Complete, nil)
			if f.stops != 1 || f.starts != 1 {
				t.Fatal("repeated power operation")
			}
		})
	}
}

func TestExpiredBusinessProbeCannotCompleteRecovery(t *testing.T) {
	f := setup(t, c.Cloud)
	f.expect(t, Stopping, nil)
	f.expect(t, Starting, nil)
	f.expect(t, Checking, nil)
	j := f.expect(t, Checking, nil)
	recoverLive := f.Recovery
	f.Recovery = func(ctx context.Context, record Record) (Recovery, error) {
		live, err := recoverLive(ctx, record)
		live.ProbeValidUntil = time.Now().Add(-time.Nanosecond)
		return live, err
	}
	got := f.expect(t, Checking, ErrEvidence)
	if got != j {
		t.Fatal("expired probe changed the pinned pair")
	}
	f.Recovery = recoverLive
	f.expect(t, Complete, nil)
}
