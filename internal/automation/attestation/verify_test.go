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

package attestation

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

type fixture struct {
	v     *Verifier
	s     Subject
	grant Grant
	w     Witness
	p     Readback
	r     wire.Response
	now   time.Time
}

const oldBoot = "d0db6e9e-53dd-4816-b93f-0e45bda63f0d"

func marshal(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func setup(t *testing.T, platform c.Platform) *fixture {
	t.Helper()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	scope := c.Scope{Platform: platform, Namespace: "tenant", ConnectionID: "site", Project: "project"}
	b := c.Binding{Scope: scope, ClusterUID: "cluster", MachineUID: "machine", VMUUID: strings.Repeat("1", 32)}
	d := vm.Delivery{
		Create:    c.Operation{Binding: b, ID: strings.Repeat("2", 32), Action: c.Create},
		Version:   vm.DeliveryVersion{SecretUID: "unpublished", ResourceVersion: "123", Channel: vm.UserData},
		NetworkID: strings.Repeat("3", 32), ImageID: strings.Repeat("4", 32),
	}
	s := Subject{Delivery: d, MachineInfrastructureUID: "infra", Account: strings.Repeat("5", 32), TagUUID: strings.Repeat("6", 32),
		NodeUID: "node", BootID: "104b0ac6-de05-4602-93ce-b8c47a62e233"}
	f := &fixture{
		s: s, now: now,
		grant: Grant{Scope: scope, Operation: d.Create, Receipt: c.NewReceipt(c.Completed, "task", c.NoFailure), Subject: s, Principal: "issuer", Revision: "7", SessionID: "link", ValidUntil: now.Add(time.Hour)},
		w:     Witness{Subject: s, Principal: "observer", SessionID: "link", ValidUntil: now.Add(time.Minute)},
		p:     Readback{Scope: scope, Instances: []c.Instance{{Binding: b, Protected: true, Running: true, State: c.Present}}, Subject: s, Platform: vm.CopyUnreadable, ObservedAt: now},
		r:     wire.Response{Version: wire.Version, BootID: s.BootID, ObservedAt: now, Outcome: wire.Consumed, OriginalChannel: wire.Absent},
	}
	f.v = &Verifier{
		Authorizer: f.grant.Principal, Observer: f.w.Principal, now: func() time.Time { return f.now },
		Authorize: func(context.Context, Subject) (Grant, error) { return f.grant, nil },
		Inspect:   func(context.Context, Subject) (Readback, error) { return f.p, nil },
		Observe: func(_ context.Context, _ Subject, ch wire.Challenge) (Witness, error) {
			w := f.w
			if w.Response == nil {
				r := f.r
				r.Nonce = ch.Nonce
				w.Response = marshal(t, r)
			}
			return w, nil
		},
	}
	return f
}

func TestVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../test/fixtures/attestation/v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Platform            c.Platform
		Tag                 string
		Challenge, Response json.RawMessage
	}
	if json.Unmarshal(raw, &vectors) != nil || len(vectors) != 4 {
		t.Fatal("invalid vectors")
	}
	seen := map[c.Platform]int{}
	for _, v := range vectors {
		f := setup(t, v.Platform)
		ch, err := wire.ParseChallenge(v.Challenge, f.now)
		if err != nil {
			t.Fatal(err)
		}
		r, err := wire.ParseResponse(v.Response)
		if err != nil || r.Nonce != ch.Nonce {
			t.Fatal("invalid response")
		}
		f.s.BootID = r.BootID
		f.p.Subject, f.w.Subject, f.grant.Subject = f.s, f.s, f.s
		f.r = r
		if v.Tag == wire.Present {
			f.p.Platform = vm.CopyReadable
		}
		result, err := f.v.Collect(t.Context(), f.s)
		if err != nil || result.Subject != f.s || result.Platform != f.p.Platform || result.Outcome != wire.Consumed ||
			result.ValidUntil != f.w.ValidUntil || (result.Guest == vm.CopyReadable) != (r.OriginalChannel == wire.Present) {
			t.Fatal("copy states or expiry not preserved", err)
		}
		seen[v.Platform]++
	}
	if seen[c.Cloud] != 2 || seen[c.ZSvirt] != 2 {
		t.Fatal("missing platform coverage")
	}
}

func TestReject(t *testing.T) {
	for _, tc := range []struct {
		name   string
		want   error
		change func(*fixture)
	}{
		{"missing source", ErrHost, func(f *fixture) { f.v.Observe = nil }},
		{"whitespace alias", ErrHost, func(f *fixture) { f.v.Observer = " " + f.v.Authorizer; f.w.Principal = f.v.Observer }},
		{"case alias", ErrHost, func(f *fixture) { f.v.Observer = strings.ToUpper(f.v.Authorizer); f.w.Principal = f.v.Observer }},
		{"intent only", ErrBinding, func(f *fixture) { f.grant.Receipt = c.Receipt{} }},
		{"task pending", ErrBinding, func(f *fixture) { f.grant.Receipt = c.NewReceipt(c.Accepted, "job", c.NoFailure) }},
		{"unknown receipt", ErrBinding, func(f *fixture) { f.grant.Receipt = c.NewReceipt(c.Unknown, "job", c.Timeout) }},
		{"unrelated receipt", ErrBinding, func(f *fixture) { f.grant.Operation.ID = f.s.Account }},
		{"issuer project", ErrBinding, func(f *fixture) { f.grant.Scope.Project = "other" }},
		{"observer project", ErrBinding, func(f *fixture) { f.p.Scope.Project = "other" }},
		{"missing ownership", ErrBinding, func(f *fixture) { f.p.Instances[0].Protected = false }},
		{"ambiguous ownership", ErrBinding, func(f *fixture) { f.p.Instances = append(f.p.Instances, f.p.Instances[0]) }},
		{"swapped instance", ErrBinding, func(f *fixture) { f.p.Instances[0].Binding.VMUUID = f.s.Account }},
		{"same authority", ErrHost, func(f *fixture) { f.v.Observer = f.v.Authorizer; f.w.Principal = f.v.Authorizer }},
		{"expired authorization", wire.ErrTime, func(f *fixture) { f.grant.ValidUntil = f.now }},
		{"expired session", wire.ErrTime, func(f *fixture) { f.w.ValidUntil = f.now }},
		{"untrusted issuer", ErrGrant, func(f *fixture) { f.grant.Principal = "user" }},
		{"untrusted peer", ErrHost, func(f *fixture) { f.w.Principal = "user" }},
		{"migration", ErrHost, func(f *fixture) { f.w.SessionID = "previous" }},
		{"node replacement", ErrBinding, func(f *fixture) { f.w.Subject.NodeUID = "another" }},
		{"machine", ErrBinding, func(f *fixture) { f.w.Subject.Delivery.Create.Binding.MachineUID = "replacement-machine" }},
		{"account", ErrBinding, func(f *fixture) { f.grant.Subject.Account = f.s.TagUUID }},
		{"wrong VM", ErrBinding, func(f *fixture) { f.w.Subject.Delivery.Create.Binding.VMUUID = f.s.Account }},
		{"previous boot", ErrBinding, func(f *fixture) { f.r.BootID = oldBoot }},
		{"wrong endpoint", ErrBinding, func(f *fixture) { f.p.Subject.Delivery.Create.Binding.Scope.ConnectionID = "replaced" }},
		{"request", ErrBinding, func(f *fixture) { f.p.Subject.Delivery.Create.ID = f.s.Account }},
		{"tag substitution", ErrBinding, func(f *fixture) { f.p.Subject.TagUUID = f.s.Account }},
		{"issuance", ErrBinding, func(f *fixture) { f.grant.Subject.Delivery.Version.ResourceVersion = "124" }},
		{"clock ahead", wire.ErrTime, func(f *fixture) { f.r.ObservedAt = f.now.Add(time.Nanosecond) }},
		{"before challenge", wire.ErrTime, func(f *fixture) { f.r.ObservedAt = f.now.Add(-time.Nanosecond) }},
		{"old platform sample", wire.ErrTime, func(f *fixture) { f.p.ObservedAt = f.now.Add(-time.Nanosecond) }},
		{"missing platform", ErrPlatform, func(f *fixture) { f.p.Platform = vm.CopyUnknown }},
		{"missing guest", ErrGuest, func(f *fixture) { f.r.OriginalChannel = wire.Unknown }},
		{"no node", ErrBinding, func(f *fixture) { f.s.NodeUID = ""; f.p.Subject, f.w.Subject, f.grant.Subject = f.s, f.s, f.s }},
		{"opaque failure", ErrHost, func(f *fixture) {
			f.v.Observe = func(context.Context, Subject, wire.Challenge) (Witness, error) {
				return Witness{}, errors.New("SECRET")
			}
		}},
		{"revoked", ErrGrant, func(f *fixture) {
			f.v.Inspect = func(context.Context, Subject) (Readback, error) { f.grant.Revision = "8"; return f.p, nil }
		}},
		{"late response", wire.ErrTime, func(f *fixture) {
			observe := f.v.Observe
			f.v.Observe = func(ctx context.Context, s Subject, ch wire.Challenge) (Witness, error) {
				f.now = ch.ValidUntil
				return observe(ctx, s, ch)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
				f := setup(t, platform)
				tc.change(f)
				result, err := f.v.Collect(t.Context(), f.s)
				if err != tc.want || result != (Evidence{}) {
					t.Fatalf("%s: got %v, want %v", platform, err, tc.want)
				}
			}
		})
	}
}

func TestReplayAndOverlap(t *testing.T) {
	f := setup(t, c.Cloud)
	observe := f.v.Observe
	f.v.Observe = func(ctx context.Context, s Subject, ch wire.Challenge) (Witness, error) {
		if _, err := f.v.Collect(ctx, s); err != ErrBusy {
			t.Fatal("overlapping read accepted")
		}
		if ch.ValidUntil.Sub(ch.IssuedAt) != wire.MaxAge || strings.Contains(string(marshal(t, ch)), string(s.Delivery.Version.SecretUID)) {
			t.Fatal("invalid challenge")
		}
		w, err := observe(ctx, s, ch)
		f.w = w
		return w, err
	}
	if _, err := f.v.Collect(t.Context(), f.s); err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.Collect(t.Context(), f.s); err != ErrReplay {
		t.Fatal("response replayed")
	}
	fresh := setup(t, c.Cloud)
	fresh.w = f.w
	if _, err := fresh.v.Collect(t.Context(), fresh.s); err != ErrReplay {
		t.Fatal("response survived restart")
	}
	fresh.w.Response = nil
	if _, err := fresh.v.Collect(t.Context(), fresh.s); err != nil {
		t.Fatal("recovery failed", err)
	}
}

func TestMessageBoundary(t *testing.T) {
	f := setup(t, c.Cloud)
	f.r.Nonce = strings.Repeat("a", 64)
	r := string(marshal(t, f.r))
	for _, key := range []string{`"protected":true`, `"cleared":true`, `"nonce":"other"`, `"bootstrap":"SECRET"`, `"digest":"SECRET"`, `"BootID":"other"`} {
		raw := []byte("{" + key + "," + r[1:])
		if _, err := wire.ParseResponse(raw); err != wire.ErrInvalid {
			t.Fatal("unsafe response")
		}
	}
	ch := wire.Challenge{Version: wire.Version, Nonce: f.r.Nonce, IssuedAt: f.now, ValidUntil: f.now.Add(wire.MaxAge)}
	data := marshal(t, ch)
	if _, err := wire.ParseChallenge(data, ch.ValidUntil); err != wire.ErrTime {
		t.Fatal("expired")
	}
	if _, err := wire.ParseChallenge(data, ch.IssuedAt.Add(-time.Nanosecond)); err != wire.ErrTime {
		t.Fatal("future")
	}
	ch.ValidUntil = ch.ValidUntil.Add(time.Nanosecond)
	if _, err := wire.ParseChallenge(marshal(t, ch), f.now); err != wire.ErrTime {
		t.Fatal("unbounded")
	}
	if _, err := wire.ParseChallenge(append([]byte(`{"command":"SECRET",`), data[1:]...), f.now); err != wire.ErrInvalid {
		t.Fatal("unsafe request")
	}
	if _, err := wire.ParseResponse(append([]byte(strings.Repeat(" ", wire.MaxBytes)), r...)); err != wire.ErrInvalid {
		t.Fatal("oversize")
	}
}
