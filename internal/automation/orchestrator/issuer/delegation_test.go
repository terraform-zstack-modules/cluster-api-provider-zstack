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

package issuer

import (
	"testing"
	"time"

	g "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/guest/policy"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

func TestMaintenanceWindow(t *testing.T) {
	now := time.Now()
	q := publication{auth: g.Authorization{ValidUntil: now.Add(time.Hour)}}
	w := policy.Window{StopID: "stop", StartID: "start", RemoveID: "remove", Approval: policy.Approval{Opens: now.Add(-time.Minute), Closes: now.Add(time.Minute), ValidUntil: now.Add(2 * time.Minute), AllowRemove: true, AllowRead: true, AllowStopStart: true, LoadProtected: true}}
	commands := q.window(w, g.Target{}, "tag", true)
	if len(commands) != 6 {
		t.Fatal("expected independent maintenance permissions")
	}
	for _, p := range commands {
		if p.Target.Action != g.ReadOriginal && p.ValidUntil.After(w.Closes) {
			t.Fatal("window extended")
		}
	}
	w.LoadProtected = false
	if len(q.window(w, g.Target{}, "tag", true)) != 4 {
		t.Fatal("unprotected power")
	}
	w.Opens = now.Add(time.Second)
	if len(q.window(w, g.Target{}, "tag", true)) != 3 {
		t.Fatal("early maintenance")
	}
}
func TestExplicitRetirement(t *testing.T) {
	var q publication
	v := &q.grant.Retirement
	v.Mode = "Delay"
	v.DedicatedRoot, v.RetentionVerified, v.NoManagedBackends = true, true, true
	e := g.Evidence{RootUUID: "root"}
	target := g.Target{Action: g.ReadOriginal, Create: c.Operation{ID: "id"}}
	if len(q.recover(target, e, true)) != 0 {
		t.Fatal("implicit retirement")
	}
	q.config.AllowRetire = true
	if len(q.recover(target, e, false)) != 1 || len(q.recover(target, e, true)) != 2 {
		t.Fatal("read/write separation")
	}
	q.historical = true
	if got := q.recover(target, e, true); len(got) != 1 || got[0].Target.Action != g.ReadOriginal {
		t.Fatal("historical write")
	}
	q.historical = false
	e.Recycle = &c.RecycleTarget{State: c.InRecycleBin}
	if len(q.recover(target, e, true)) != 1 {
		t.Fatal("rearmed a completed write")
	}
}
