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
	"encoding/json"
	"testing"
	"time"

	g "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	u "github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/unattended"
)

func testScope(platform, account, operator string) AuditScope {
	b, _ := json.Marshal([]string{platform, account, operator})
	return AuditScope{Platform: platform, Owner: account, Automation: u.Digest(b)}
}
func TestApprovedOperatorOnly(t *testing.T) {
	account := "32345678123456781234567812345678"
	user := "42345678123456781234567812345678"
	other := "52345678123456781234567812345678"
	cloud := testScope(cloudPlatform, account, user)
	virt := testScope(virtPlatform, account, account)
	if !cloud.allows(account, user) || !virt.allows(account, account) {
		t.Fatal("approved operator denied")
	}
	if cloud.allows(account, account) || cloud.allows(account, other) || cloud.allows(other, user) || virt.allows(account, user) ||
		testScope(cloudPlatform, account, account).allows(account, account) || testScope(virtPlatform, account, user).allows(account, user) {
		t.Fatal("accepted a different owner or operator")
	}
	cloud.Platform = virtPlatform
	if cloud.allows(account, account) {
		t.Fatal("cross-platform scope")
	}
}

func TestNativeTime(t *testing.T) {
	vm := "12345678123456781234567812345678"
	task := "22345678123456781234567812345678"
	account := "32345678123456781234567812345678"
	stamp := time.Date(2026, 12, 8, 7, 29, 25, 0, time.UTC)
	r := ActionReceipt{Action: g.StopVM, Operation: task, Task: task, VM: vm, Account: account, Version: "13", VisibleAt: stamp.Add(5 * time.Second)}
	a := NativeAudit{ID: 1, APIName: apiNames[g.StopVM], VM: vm, Request: task, Account: account, CreateTime: stamp.UnixMilli() + 125, Duration: 7091, Success: true}
	scope := testScope(virtPlatform, account, account)
	clock := u.Digest([]byte("snapshot"))
	s := StateTime{VM: vm, Task: task, State: "Stopped", LastOpDate: "Dec 8, 2026 3:29:25 PM", OffsetMinutes: 480, Clock: clock}
	b, err := BoundsFor(r, a, s, clock, scope)
	if err != nil || b.State != stamp || b.Precision != time.Second || b.StateToVisible != 5*time.Second || b.StartToVisible != 11966*time.Millisecond {
		t.Fatal("time binding", err)
	}
	s.LastOpDate = "2026-12-08T15:29:25.012+08:00"
	b, err = BoundsFor(r, a, s, clock, scope)
	if err != nil || b.Precision != time.Millisecond || b.StateToVisible != 4988*time.Millisecond {
		t.Fatal("precision")
	}
	for _, alter := range []func(*NativeAudit, *StateTime){
		func(a *NativeAudit, _ *StateTime) { a.Request = vm },
		func(a *NativeAudit, _ *StateTime) { a.Success = false },
		func(a *NativeAudit, _ *StateTime) { a.CreateTime /= 1000 },
		func(_ *NativeAudit, s *StateTime) { s.OffsetMinutes = 0 },
		func(_ *NativeAudit, s *StateTime) { s.LastOpDate = "2026-12-08T15:29:26+08:00" },
		func(_ *NativeAudit, s *StateTime) { s.Clock = "" },
		func(_ *NativeAudit, s *StateTime) { s.State = "Running" },
	} {
		x, y := a, s
		alter(&x, &y)
		if _, err := BoundsFor(r, x, y, clock, scope); err == nil {
			t.Fatal("unbound platform time")
		}
	}
}

func TestRetirementOrder(t *testing.T) {
	for _, taskFirst := range []bool{true, false} {
		o := observerDirs(t)
		v := visibility{run: &observationRun{observer: o, boot: Boot{Attempt: sampleID}}, first: map[string]ActionReceipt{}, retired: map[string]ActionReceipt{}, tasks: map[string]ActionReceipt{}}
		const uid = "machine"
		a := ActionReceipt{Action: g.RetireVM, Operation: "retire-11111111111111111111111111111111", VM: "11111111111111111111111111111111", Version: "13", VisibleAt: time.Now().UTC()}
		job := ActionReceipt{Operation: a.Operation, VM: a.VM, Task: "22222222222222222222222222222222"}
		if taskFirst {
			v.tasks[uid] = job
		} else {
			v.retired[uid] = a
		}
		if v.join(uid) != nil || len(v.first) != 0 {
			t.Fatal("partial")
		}
		v.tasks[uid], v.retired[uid] = job, a
		if v.join(uid) != nil || v.first[a.Operation].Task != job.Task {
			t.Fatal("order")
		}
		a.Root = "33333333333333333333333333333333"
		v.retired[uid] = a
		if v.join(uid) == nil {
			t.Fatal("root replacement")
		}
		a.Root = ""
		v.retired[uid] = a
		job.VM = job.Task
		v.tasks[uid] = job
		if v.join(uid) == nil {
			t.Fatal("mismatched task")
		}
	}
}
