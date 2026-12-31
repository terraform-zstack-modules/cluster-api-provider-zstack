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

package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/endpoint"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
)

func TestProjected(t *testing.T) {
	template, p := listener(t)
	target := template.pin.Target
	src := projectionSource{File: filepath.Join(t.TempDir(), "policy"), Control: template.pin.Control,
		Address: target.Address, AccountUUID: template.pin.AccountUUID, ListenerID: target.ListenerID,
		FrontendID: target.FrontendID}
	path := t.TempDir()
	if os.Chmod(path, 0700) != nil {
		t.Fatal("permissions")
	}
	s := server{dir: directory(path), pin: template.pin, source: &src}
	publish := func(until time.Time) {
		v := endpoint.Projection{ClientSHA256: p.ClientSHA256, Binding: p.Delegation.Binding, Network: s.pin.Network,
			Delegation: &p.Delegation, FreshUntil: until}
		raw, e := json.Marshal([]endpoint.Projection{v})
		if e != nil || os.WriteFile(src.File+".new", raw, 0400) != nil || os.Rename(src.File+".new", src.File) != nil {
			t.Fatal("projection")
		}
	}
	now := time.Now().UTC()
	publish(now.Add(time.Minute))
	pin, _, e := src.read()
	if e != nil || src.initialize(s.dir, pin) != nil {
		t.Fatal("initialize")
	}
	first := request(t, s, p, nil, http.StatusOK)
	x := add(p, first.Snapshot.Revision)
	request(t, s, p, &x, http.StatusOK)
	publish(now.Add(-time.Minute))
	request(t, s, p, nil, http.StatusServiceUnavailable)
	p.Delegation.Grant.GrantID = "renewed"
	publish(now.Add(time.Minute))
	if !*request(t, s, p, nil, http.StatusOK).Added {
		t.Fatal("lost original receipt")
	}
	p.Delegation.Retiring = true
	p.Delegation.Grant.GrantID = "detach-projection"
	p.Delegation.Grant.Plan = cloud.Plan{ID: "detach", Old: x.Member}
	publish(now.Add(time.Minute))
	before := request(t, s, p, nil, http.StatusOK)
	x.Add = false
	x.Revision = before.Snapshot.Revision
	x.GrantID = "detach-projection"
	x.PlanID = "detach"
	request(t, s, p, &x, http.StatusOK)
	if src.initialize(s.dir, pin) != nil || !*request(t, s, p, nil, http.StatusOK).Removed {
		t.Fatal("restart")
	}
	if os.Remove(filepath.Join(path, stateFile)) != nil || src.initialize(s.dir, pin) == nil {
		t.Fatal("lost ledger")
	}
}
