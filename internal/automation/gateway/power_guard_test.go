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

package gateway

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

// The other controller borrowed before Stop. Even an activated loan must
// not reach the platform once the original power claim has been recorded.
func TestPowerBlocksAlreadyActivatedRead(t *testing.T) {
	for _, kind := range []c.Platform{c.Cloud, c.ZSvirt} {
		f := startFixture(t, kind)
		a := f.auth
		a.Target.Action, a.Target.ReadOf = ReadOriginal, CreateVM
		cmd := Command{Target: a.Target}
		approved := permit(a, cmd)
		upstream := httptest.NewTLSServer(&syntheticAPI{site: a.Site})
		p := siteFixture(t, upstream, a.Site, []Permit{approved})
		upstream.Close()
		ctx := t.Context()
		p.EvidenceUID = "evidence"
		api := p.API.(client.Client)
		cm := &core.ConfigMap{ObjectMeta: meta.ObjectMeta{Name: EvidenceName, Namespace: siteNS, UID: p.EvidenceUID}}
		if err := api.Create(ctx, cm); err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
		calls := 0
		srv := f.startServer(t, dir, p.Resolve, func(context.Context, Permit, Command, func() bool) (Result, error) {
			calls++
			return Result{Outcome: c.Completed}, nil
		})
		req := request{Version: protocol, Nonce: id(30), Ref: Ref{Site: a.Site, ID: id(31)}, Method: issue, Proposal: &proposal{Authorization: a, Until: time.Now().Add(20 * time.Second)}}
		for _, method := range []string{issue, activate} {
			req.Method = method
			if _, ok := srv.handle(ctx, req); !ok {
				t.Fatalf("rejected %s", method)
			}
		}
		stop := a.Target
		stop.Action, stop.ReadOf, stop.OperationID = StopVM, "", id(33)
		proof := Evidence{Site: a.Site, Create: stop.Create, RequestUID: stop.RequestUID, InfrastructureUID: stop.InfrastructureUID, ImageID: approved.ImageID, NetworkID: approved.NetworkID, Outcome: c.Completed,
			Stop: PowerEvidence{Target: stop, TaskID: id(33), SessionRevoked: true}}
		raw, err := json.Marshal(proof)
		if err != nil {
			t.Fatal(err)
		}
		cm.Data = map[string]string{stop.Create.ID: string(raw)}
		if err = api.Update(ctx, cm); err != nil {
			t.Fatal(err)
		}
		req.Method, req.Proposal, req.Command = execute, nil, &cmd
		if _, ok := srv.handle(ctx, req); ok || calls != 0 {
			t.Fatal("parallel read entered the dispatch path")
		}
		req.Command = nil
		for _, method := range []string{revoke, inspect} {
			req.Method = method
			if _, ok := srv.handle(ctx, req); !ok {
				t.Fatalf("cannot close %s", method)
			}
		}
	}
}

func TestOnlyOriginalPowerReadDuringTransition(t *testing.T) {
	for _, kind := range []c.Platform{c.Cloud, c.ZSvirt} {
		a := startFixture(t, kind).auth
		e := Evidence{Site: a.Site, Create: a.Target.Create, Outcome: c.Completed}
		ordinary := a.Target
		ordinary.Action, ordinary.ReadOf = ReadOriginal, CreateVM
		for i, action := range []Action{StopVM, StartVM} {
			powerTarget := a.Target
			powerTarget.Action, powerTarget.OperationID = action, id(38+i)
			original := powerTarget
			original.Action, original.ReadOf = ReadOriginal, action
			proof := &e.Stop
			if action == StartVM {
				proof = &e.Start
			}
			*proof = PowerEvidence{Target: powerTarget, TaskID: powerTarget.OperationID}
			if e.allowPowerRead(original) {
				t.Fatal("unconfirmed session")
			}
			proof.SessionRevoked = true
			if !e.allowPowerRead(original) {
				t.Fatal("original read blocked")
			}
			wrong := original
			wrong.OperationID = id(70)
			if e.allowPowerRead(wrong) {
				t.Fatal("foreign command")
			}
			for _, read := range []Action{CreateVM, ResolveMember, RetireVM, RemoveTag} {
				ordinary.ReadOf = read
				if e.allowPowerRead(ordinary) {
					t.Fatal("parallel read dispatched")
				}
			}
			proof.Completed = true
			if !e.allowPowerRead(ordinary) || !e.allowPowerRead(original) {
				t.Fatal("completion did not release reader")
			}
		}
	}
}

func TestPowerGuardScope(t *testing.T) {
	a := startFixture(t, c.Cloud).auth
	a.Target.Action, a.Target.ReadOf = ReadOriginal, CreateVM
	q := permit(a, Command{Target: a.Target})
	ts := httptest.NewTLSServer(&syntheticAPI{site: a.Site})
	p := siteFixture(t, ts, a.Site, []Permit{q})
	ts.Close()
	p.EvidenceUID = "guard"
	ctx := t.Context()
	api := p.API.(client.Client)
	stop := a.Target
	stop.Action, stop.ReadOf, stop.OperationID = StopVM, "", id(37)
	e := Evidence{Site: a.Site, Create: stop.Create, RequestUID: stop.RequestUID, InfrastructureUID: stop.InfrastructureUID, ImageID: q.ImageID, NetworkID: q.NetworkID, Outcome: c.Completed,
		Stop: PowerEvidence{Target: stop, TaskID: stop.OperationID, SessionRevoked: true}}
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	cm := &core.ConfigMap{ObjectMeta: meta.ObjectMeta{Name: EvidenceName, Namespace: siteNS, UID: p.EvidenceUID}, Data: map[string]string{e.Create.ID: string(raw)}}
	if err = api.Create(ctx, cm); err != nil {
		t.Fatal(err)
	}
	other := q
	other.Target.Create.ID = id(87)
	other.Target.OperationID = id(87)
	if p.allowRead(ctx, other) {
		t.Fatal("same VM but different creation")
	}
	other.Target.Create.Binding.VMUUID = id(88)
	if !p.allowRead(ctx, other) {
		t.Fatal("unrelated machine blocked")
	}
	q.Target = stop
	q.Target.Action, q.Target.ReadOf = ReadOriginal, StopVM
	if !p.allowRead(ctx, q) {
		t.Fatal("matching power observation denied")
	}
	q.Target.RequestUID = uid(41)
	if p.allowRead(ctx, q) {
		t.Fatal("wrong request matched")
	}
	p.EvidenceUID = "replaced"
	if p.allowRead(ctx, other) {
		t.Fatal("missing original ledger")
	}
}
