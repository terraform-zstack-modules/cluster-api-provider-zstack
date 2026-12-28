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

package revoke

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	strict "sigs.k8s.io/json"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

// The trusted target is locked before DELETE, independently of the readbacks.
// Neither document contains tag bodies, bootstrap hashes or credentials.
type binding struct{ Machine, VM, Job, TagUUID string }
type Target struct {
	Version, Account, Network, Image, Access, Method string
	Scope                                            c.Scope
	Target, Neighbor                                 binding
}

type snapshot struct {
	At                                               time.Time
	VM, NeighborVM, NodeUID, BootID                  string
	JoinCount                                        *int
	Platform, Guest, NeighborPlatform, NeighborGuest string
}

type evidence struct {
	Target
	ConsumedAt, RemovedAt                                               time.Time
	Hot                                                                 *snapshot `json:",omitempty"`
	MaintenanceApproved                                                 *bool     `json:",omitempty"`
	Before, After, Reboot                                               snapshot
	CrossTenantDenied, NoSensitiveOutput, Cleaned, DelayedUntilConsumed bool
}

var (
	uuid     = regexp.MustCompile("^[0-9a-f]{32}$")
	objectID = regexp.MustCompile("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
)

const (
	hotMethod         = "Hot"
	maintenanceMethod = "StopStart"
	nativeMode        = "Native"
	present           = "Present"
	absent            = "Absent"
)

func validID(id string) bool {
	return objectID.MatchString(id) && id != "00000000-0000-0000-0000-000000000000"
}

func (t Target) valid() bool {
	if !c.CleanupCompatible(t.Scope.Platform, t.Version, t.Method) {
		return false
	}
	if t.Access != "Gateway" && (t.Access != nativeMode || t.Scope.Platform != c.Cloud) {
		return false
	}
	for _, s := range []string{t.Scope.Project, t.Scope.ConnectionID, t.Scope.Namespace} {
		if s == "" || strings.TrimSpace(s) != s {
			return false
		}
	}
	used := map[string]bool{strings.Repeat("0", 32): true}
	for _, v := range []string{t.Account, t.Network, t.Image,
		t.Target.Machine, t.Target.VM, t.Target.Job, t.Target.TagUUID,
		t.Neighbor.Machine, t.Neighbor.VM, t.Neighbor.Job, t.Neighbor.TagUUID} {
		if !uuid.MatchString(v) || used[v] {
			return false
		}
		used[v] = true
	}
	return true
}

func (s snapshot) matches(t Target, node, platform, guest string) bool {
	return s.VM == t.Target.VM && s.NeighborVM == t.Neighbor.VM && validID(s.BootID) &&
		s.NeighborPlatform == present && s.NeighborGuest == present && s.JoinCount != nil &&
		s.Platform == platform && s.Guest == guest && s.NodeUID == node &&
		((node == "" && *s.JoinCount == 0) || (validID(node) && *s.JoinCount == 1))
}

func (e evidence) matches(t Target) bool {
	if e.Target != t || !t.valid() || !e.CrossTenantDenied || !e.NoSensitiveOutput ||
		!e.Cleaned || !e.DelayedUntilConsumed {
		return false
	}
	times := []time.Time{e.Before.At, e.ConsumedAt, e.RemovedAt, e.After.At, e.Reboot.At}
	for i, v := range times {
		if v.IsZero() || i > 0 && !times[i-1].Before(v) {
			return false
		}
	}
	node := e.After.NodeUID
	if !validID(node) || (e.Before.NodeUID != "" && e.Before.NodeUID != node) ||
		!e.Before.matches(t, e.Before.NodeUID, present, present) || !e.After.matches(t, node, absent, absent) ||
		!e.Reboot.matches(t, node, absent, absent) || e.Reboot.BootID == e.After.BootID ||
		e.Reboot.BootID == e.Before.BootID {
		return false
	}
	if t.Method == hotMethod {
		return e.Hot == nil && e.MaintenanceApproved == nil && e.Before.BootID == e.After.BootID
	}
	return e.MaintenanceApproved != nil && *e.MaintenanceApproved && e.Hot != nil &&
		e.RemovedAt.Before(e.Hot.At) && e.Hot.At.Before(e.After.At) &&
		e.Hot.matches(t, node, absent, present) && e.Before.BootID == e.Hot.BootID && e.After.BootID != e.Hot.BootID
}

func check(approval, data []byte) bool {
	var target Target
	var actual evidence
	if issues, err := strict.UnmarshalStrict(approval, &target); err != nil || len(issues) != 0 {
		return false
	}
	issues, err := strict.UnmarshalStrict(data, &actual)
	return err == nil && len(issues) == 0 && actual.matches(target)
}

func TestRevokeEvidence(t *testing.T) {
	a, hasTarget := os.LookupEnv("CAPZ_REVOKE_TARGET")
	b, hasEvidence := os.LookupEnv("CAPZ_REVOKE_EVIDENCE")
	if !hasTarget && !hasEvidence {
		t.Skip("independent channel observations required")
	}
	expected, err := os.ReadFile(a)
	if err != nil {
		t.Fatal("missing approved target")
	}
	observed, err := os.ReadFile(b)
	if err != nil || !check(expected, observed) {
		t.Fatal("unverified bootstrap removal")
	}
}

func sample(platform c.Platform) (Target, evidence) {
	id := func(i int) string { return fmt.Sprintf("%032x", i) }
	t := Target{Version: "1.2.3", Method: hotMethod, Access: "Gateway",
		Scope:   c.Scope{Platform: platform, ConnectionID: "connection", Namespace: "tenant", Project: "project"},
		Account: id(1), Network: id(2), Image: id(3),
		Target: binding{id(4), id(5), id(6), id(7)}, Neighbor: binding{id(8), id(9), id(10), id(11)}}
	s := snapshot{VM: t.Target.VM, NeighborVM: t.Neighbor.VM, At: time.Unix(1, 0),
		BootID:    "12345678-0000-0000-0000-000000000001",
		JoinCount: new(0), Platform: present, Guest: present, NeighborPlatform: present, NeighborGuest: present}
	e := evidence{Target: t, Before: s, ConsumedAt: time.Unix(2, 0), RemovedAt: time.Unix(3, 0),
		CrossTenantDenied: true, NoSensitiveOutput: true, Cleaned: true, DelayedUntilConsumed: true}
	s.At, s.JoinCount, s.NodeUID = time.Unix(4, 0), new(1), "12345678-0000-0000-0000-000000000002"
	s.Platform, s.Guest = absent, absent
	e.After = s
	s.At, s.BootID = time.Unix(5, 0), "12345678-0000-0000-0000-000000000003"
	e.Reboot = s
	return t, e
}

func TestRemovalBoundaries(t *testing.T) {
	for _, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
		approved, e := sample(platform)
		native := approved
		native.Access = nativeMode
		if native.valid() != (platform == c.Cloud) {
			t.Fatal("unverified native access")
		}
		a, err := json.Marshal(approved)
		if err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(e)
		if err != nil || !check(a, data) {
			t.Fatal("matching observation rejected")
		}
		for name, mutate := range map[string]func(*evidence){
			"mixed method":       func(e *evidence) { e.Method = maintenanceMethod },
			"hidden maintenance": func(e *evidence) { e.MaintenanceApproved = new(true) },
			"hot failure":        func(e *evidence) { e.Hot = &e.After },
			"mixed mode":         func(e *evidence) { e.Access = nativeMode },
			"foreign tenant":     func(e *evidence) { e.Scope.Project = "foreign" },
			"foreign batch":      func(e *evidence) { e.Target.Target.Job = fmt.Sprintf("%032x", 12) },
			"foreign VM":         func(e *evidence) { e.After.VM = e.Neighbor.VM },
			"wrong tag":          func(e *evidence) { e.Target.Target.TagUUID = e.Neighbor.TagUUID },
			"early removal":      func(e *evidence) { e.ConsumedAt = e.RemovedAt },
			"no wait":            func(e *evidence) { e.DelayedUntilConsumed = false },
			"permission denied":  func(e *evidence) { e.After.Platform = "Denied" },
			"read error":         func(e *evidence) { e.After.Guest = "" },
			"missing marker":     func(e *evidence) { e.Before.Guest = absent },
			"still readable":     func(e *evidence) { e.Reboot.Guest = present },
			"neighbor lost":      func(e *evidence) { e.After.NeighborPlatform = absent },
			"neighbor metadata":  func(e *evidence) { e.Reboot.NeighborGuest = absent },
			"no restart":         func(e *evidence) { e.Reboot.BootID = e.After.BootID },
			"rejoined":           func(e *evidence) { e.Reboot.JoinCount = new(2) },
			"unknown count":      func(e *evidence) { e.Before.JoinCount = nil },
			"node replaced":      func(e *evidence) { e.Reboot.NodeUID = e.Reboot.BootID },
			"other tenant":       func(e *evidence) { e.CrossTenantDenied = false },
			"residue":            func(e *evidence) { e.Cleaned = false },
			"output leak":        func(e *evidence) { e.NoSensitiveOutput = false },
		} {
			v := e
			mutate(&v)
			if v.matches(approved) {
				t.Error(name)
			}
		}
	}
}

func TestMaintenanceBoundaries(t *testing.T) {
	for _, platform := range []c.Platform{c.ZSvirt, c.Cloud} {
		target, e := sample(platform)
		target.Method = maintenanceMethod
		e.Target = target
		e.MaintenanceApproved = new(true)
		hot := e.After
		hot.Guest = present
		hot.At = e.RemovedAt.Add(500 * time.Millisecond)
		e.Hot = &hot
		e.After.BootID = "12345678-0000-0000-0000-000000000004"
		a, err := json.Marshal(target)
		if err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(e)
		if err != nil || !check(a, data) {
			t.Fatal("matching maintenance evidence rejected")
		}
		for name, mutate := range map[string]func(*evidence){
			"missing hot":  func(e *evidence) { e.Hot = nil },
			"no approval":  func(e *evidence) { e.MaintenanceApproved = nil },
			"denied":       func(e *evidence) { e.MaintenanceApproved = new(false) },
			"hot absent":   func(e *evidence) { e.Hot.Guest = absent },
			"tag remains":  func(e *evidence) { e.Hot.Platform = present },
			"early hot":    func(e *evidence) { e.Hot.At = e.RemovedAt },
			"late hot":     func(e *evidence) { e.Hot.At = e.After.At },
			"hot node":     func(e *evidence) { e.Hot.NodeUID = e.Hot.BootID },
			"hot count":    func(e *evidence) { e.Hot.JoinCount = new(2) },
			"hot machine":  func(e *evidence) { e.Hot.VM = e.Hot.NeighborVM },
			"hot neighbor": func(e *evidence) { e.Hot.NeighborGuest = absent },
			"hot reboot":   func(e *evidence) { e.Hot.BootID = e.Reboot.BootID },
			"no stop":      func(e *evidence) { e.After.BootID = e.Hot.BootID },
			"residual":     func(e *evidence) { e.After.Guest = present },
			"stale reboot": func(e *evidence) { e.Reboot.BootID = e.Hot.BootID },
			"no reboot":    func(e *evidence) { e.Reboot.BootID = e.After.BootID },
		} {
			v := e
			copyHot := hot
			v.Hot = &copyHot
			mutate(&v)
			if v.matches(target) {
				t.Error(name)
			}
		}
	}
}

func TestMeasuredCleanupMethods(t *testing.T) {
	for platform, v := range map[c.Platform]string{c.Cloud: "5.5.22.430", c.ZSvirt: "1.2.0.62"} {
		target, _ := sample(platform)
		target.Version = v
		if target.valid() {
			t.Fatal("hot cleanup left readable guest data")
		}
		target.Method = maintenanceMethod
		if !target.valid() {
			t.Fatal("maintenance identity rejected")
		}
		for _, alias := range []string{"v" + v, "0" + v, v + " ", v + ".0", "1.2"} {
			target.Version = alias
			if target.valid() {
				t.Fatal("ambiguous version")
			}
		}
	}
}
