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
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	u "github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/unattended"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/release/v03/seal"
)

func observerDirs(t *testing.T) observer {
	t.Helper()
	_, a := private(t)
	_, e := private(t)
	_, s := private(t)
	_, v := private(t)
	return observer{station{a, e}, s, v}
}

const sampleID = "10000000-0000-4000-b000-000000000009"

func TestCollectorCheckpoint(t *testing.T) {
	ctx := t.Context()
	o := observerDirs(t)
	l := u.Ledger{Plan: fixturePlan()}
	p := l.Checkpoint()
	putJSON(t, o.vault, "checkpoint.json", p)
	putJSON(t, o.exchange, "checkpoint.json", p)
	putJSON(t, o.archive, "ledger.json", l)
	if o.Reserve(ctx, p, sampleID) != nil {
		t.Fatal("reserve")
	}
	b, err := o.claim(ctx, p)
	if err != nil || b.ID != sampleID {
		t.Fatal("claim", err)
	}
	if _, err := o.claim(ctx, p); err == nil {
		t.Fatal("double launch")
	}
	prior := recorder{}
	row, err := prior.Capture(ctx, sampleID, Milestone{}, ErrObservation)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{sampleID, "retained"} {
		if publish(o.source, u.Digest([]byte(v))[7:], []byte(v)) != nil {
			t.Fatal("origin")
		}
	}
	for _, name := range sources {
		putJSON(t, o.source, row.ID+"."+name+".json", u.Capture{Plan: p.Plan, Platform: l.Plan.Platform, SiteUID: l.Plan.SiteUID, AttemptUID: row.ID, Kind: row.Kind, Source: name})
	}
	if o.streams(l.Plan, p, &row, nil) != nil || len(row.Sources) != 7 {
		t.Fatal("seven streams")
	}
	proof := row
	proof.Sources = nil
	putJSON(t, o.exchange, row.ID+".attempt.json", proof)
	got, err := o.Capture(ctx, row.ID, Milestone{}, ErrObservation)
	if err != nil || len(got.Sources) != 7 {
		t.Fatal("receive")
	}
	draft := l
	next, err := draft.Append(p, got)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(draft)
	if err != nil {
		t.Fatal(err)
	}
	// Bound the actual handshake independently of the fixture fsyncs on shared storage.
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ch := make(chan error, 1)
	go func() { ch <- o.Commit(ctx, p, row.ID, u.Run{Checkpoint: next, Ledger: raw}) }()
	actual, err := o.ack(ctx, p, l, row)
	if err != nil || actual != next {
		t.Fatal("advance", err)
	}
	if err := <-ch; err != nil {
		t.Fatal(err)
	}
	if _, err := o.ack(ctx, p, l, row); err == nil {
		t.Fatal("rewind")
	}
}

func TestCorruptedSources(t *testing.T) {
	for _, fault := range []string{"wrong platform", "missing", "wrong attempt", "counterfeit"} {
		o := observerDirs(t)
		l := u.Ledger{Plan: fixturePlan()}
		p := l.Checkpoint()
		row := u.Attempt{ID: sampleID, Kind: normalKind, Outcome: passed}
		for i, name := range sources {
			c := u.Capture{Plan: p.Plan, Platform: l.Plan.Platform, SiteUID: l.Plan.SiteUID, AttemptUID: row.ID, Kind: row.Kind, Source: name}
			if i == 0 {
				switch fault {
				case "wrong platform":
					c.Platform = virtPlatform
				case "missing":
					continue
				case "wrong attempt":
					c.AttemptUID = testOriginal
				case "counterfeit":
					c.OriginDigest = u.Digest([]byte(name))
				}
			}
			putJSON(t, o.source, row.ID+"."+name+".json", c)
		}
		if !errors.Is(o.streams(l.Plan, p, &row, nil), u.ErrEvidence) {
			t.Fatal("accepted", fault)
		}
	}
}

func TestIndependentBinding(t *testing.T) {
	c := seal.Connection{Platform: cloudPlatform, Project: testProject, Endpoint: "http://192.168.195.2:8080", AccountUUID: "00000000000000000000000000000001"}
	p := u.Plan{ConnectionID: c.ID(), Project: c.Project, Platform: c.Platform}
	b := Binding{Connection: c, AttemptUID: sampleID, IdentityUID: "10000000-0000-4000-b000-000000000003", PolicyUID: "10000000-0000-4000-b000-000000000004"}
	b.Origin = u.Digest(b.raw())
	seen := map[string]bool{}
	if p.ConnectionID == "" || !b.valid(p, sampleID, seen) || b.valid(p, sampleID, seen) || b.valid(p, sampleID, map[string]bool{b.IdentityUID: true}) {
		t.Fatal("identity reuse")
	}
	b.Connection.Project = testTenant
	b.Origin = u.Digest(b.raw())
	if b.valid(p, sampleID, map[string]bool{}) {
		t.Fatal("moved project")
	}
}

func TestReadinessTransport(t *testing.T) {
	for _, tc := range []struct {
		status      int
		ok, invalid bool
	}{{200, true, false}, {401, false, true}, {403, false, true}, {503, false, false}, {500, false, false}} {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/readyz" || r.Header.Get("Authorization") != "" {
				t.Error("unexpected request")
			}
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte("ok"))
		}))
		ok, err := ping(t.Context(), server.Client(), server.URL)
		server.Close()
		if ok != tc.ok || (err != nil) != tc.invalid {
			t.Fatal(tc.status)
		}
	}
}

func TestMonitorGap(t *testing.T) {
	at := time.Now().UTC()
	tr := trace{Samples: []sample{{at, true}, {at.Add(time.Second), false}, {at.Add(2 * time.Second), true}}}
	requested := at.Add(time.Millisecond)
	tr.StopRequestedAt = requested
	out, err := tr.outage(requested)
	if err != nil || out.Up.Sub(out.Down) != time.Second {
		t.Fatal("normal")
	}
	if _, err := tr.outage(at.Add(time.Second * 2)); err == nil {
		t.Fatal("before stop")
	}
	tr.Samples[2].At = at.Add(10 * time.Second)
	if _, err := tr.outage(requested); err == nil {
		t.Fatal("gap")
	}
}

func TestCollectorNoOverwrite(t *testing.T) {
	o := observerDirs(t)
	b := []byte("original")
	pin := u.Digest(b)
	if o.save(b) != nil {
		t.Fatal("initial retain")
	}
	if o.save(b) != nil {
		t.Fatal("retain")
	}
	f, err := o.vault.OpenFile(pin[7:], os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("corrupt")); err != nil || f.Close() != nil {
		t.Fatal("rewrite")
	}
	if o.save(b) == nil {
		t.Fatal("replaced evidence overwritten")
	}
}

func TestVerifyOutage(t *testing.T) {
	at := time.Now().UTC()
	tr := trace{Target: ProbeTarget{AttemptUID: sampleID, VMUUID: "11111111111111111111111111111111", CASHA256: u.Digest([]byte("fixture")), Server: "https://192.168.195.10:6443"}, Samples: []sample{{at, true}, {at.Add(time.Second), false}, {at.Add(2 * time.Second), true}}}
	tr.StopRequestedAt = at.Add(time.Millisecond)
	out, err := tr.outage(at.Add(time.Millisecond))
	raw, e := json.Marshal(tr)
	if e != nil || err != nil || !VerifyOutage(raw, out) || VerifyOutage(append(raw, ' '), out) {
		t.Fatal("mismatch")
	}
	moved := out
	moved.StopRequestedAt = moved.StopRequestedAt.Add(time.Nanosecond)
	if VerifyOutage(raw, moved) {
		t.Fatal("unbound request")
	}
	out.Down = out.Down.Add(time.Nanosecond)
	if VerifyOutage(raw, out) {
		t.Fatal("tampered annex")
	}
}
