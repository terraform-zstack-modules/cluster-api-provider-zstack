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

package faults

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	strict "sigs.k8s.io/json"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

func checksum(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

func decode(b []byte, v any) bool {
	violations, err := strict.UnmarshalStrict(b, v)
	return err == nil && len(violations) == 0
}

func privateFile(path string) []byte {
	f, err := os.Lstat(path)
	if err != nil || !f.Mode().IsRegular() || f.Mode().Perm()&0077 != 0 || f.Size() > 4<<20 {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return b
}

// Read only the cross-story links from the separately approved 1.7 index.
type installation struct {
	Platform, ServerVersion, ConnectionID, Namespace, Project string
	Management                                                struct{ Mode, SiteEvidenceDigest string }
}

func (i installation) matches(e environment, dir string) bool {
	s := e.Scope
	if i.Platform != string(s.Platform) || i.ServerVersion != e.ServerVersion || i.ConnectionID != s.ConnectionID ||
		i.Namespace != s.Namespace || i.Project != s.Project {
		return false
	}
	if i.Management.Mode != "EdgeKVM" {
		return i.Management.Mode == ""
	}
	site := privateFile(filepath.Join(dir, "edge-"+i.Platform+".json"))
	var edge struct{ NamespaceUID string }
	return i.Management.SiteEvidenceDigest == "sha256:"+checksum(site) && json.Unmarshal(site, &edge) == nil &&
		edge.NamespaceUID == e.ManagementUID
}

func indexMatches(t campaign, path, approved string) bool {
	raw := privateFile(path)
	var index struct{ Imports map[string]installation }
	if approved != t.CandidateSHA256 || checksum(raw) != approved || json.Unmarshal(raw, &index) != nil ||
		len(index.Imports) != 2 {
		return false
	}
	for _, x := range t.Targets {
		e := x.Environment
		if !index.Imports[string(e.Scope.Platform)].matches(e, filepath.Dir(path)) {
			return false
		}
	}
	return true
}

func approvedCampaign(targetJSON, evidenceJSON []byte, pin, index, approved string) bool {
	var t campaign
	var r report
	return checksum(targetJSON) == pin && decode(targetJSON, &t) && decode(evidenceJSON, &r) &&
		verify(t, r, live, pin) && indexMatches(t, index, approved)
}

func TestSubmissionEvidence(t *testing.T) {
	targetPath, a := os.LookupEnv("CAPZ_SUBMISSION_TARGET")
	evidencePath, b := os.LookupEnv("CAPZ_SUBMISSION_EVIDENCE")
	pin, h := os.LookupEnv("CAPZ_SUBMISSION_TARGET_SHA256")
	index, i := os.LookupEnv("CAPZ_SUBMISSION_INDEX")
	approved, j := os.LookupEnv("CAPZ_SUBMISSION_INDEX_SHA256")
	if !a && !b && !h && !i && !j {
		t.Skip("requires protected dual-platform campaign and audit records")
	}
	if !approvedCampaign(privateFile(targetPath), privateFile(evidencePath), pin, index, approved) {
		t.Fatal("submission evidence incomplete, untrusted or inconsistent")
	}
}

func syntheticPair() (campaign, report) {
	var seq int
	id := func() string { seq++; return fmt.Sprintf("%032x", seq) }
	uid := func() string { return "eeeeeeee-aaaa-4444-bbbb-" + id()[20:] }
	tick := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	next := func() time.Time { tick = tick.Add(time.Second); return tick }
	t := campaign{Schema: synthetic, CandidateSHA256: checksum([]byte("example"))}
	r := report{Schema: synthetic}
	for _, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
		s := c.Scope{Platform: platform, Namespace: "fixture", ConnectionID: id(), Project: "sandbox"}
		env := environment{s, "1.2.3", id(), uid(), uid(), id()}
		x := target{Environment: env}
		y := result{Environment: env}
		g := instance{id(), id(), env.AccountUUID, "unit-2", uid(), running}
		x.Guard = g
		vms := []instance{}
		pod := uid()
		for n, scenario := range []string{loss, restart, both} {
			i := intent{scenario, fmt.Sprintf("unit-%d", n), uid(), uid(), id(), id(),
				checksum([]byte(id())), checksum([]byte(id()))}
			x.Slots = append(x.Slots, i)
			if scenario == both {
				vms = append(vms, g)
			}
			count := func() counts { return counts{new(uint(1)), new(uint), new(uint), new(uint)} }
			v := recovery{Original: i, Recovered: i, Before: snapshot{next(), slices.Clone(vms)},
				Gateway: count(), Platform: count(),
				ActorUUID: env.ActorUUID, JobUUID: i.CreateID, StatusVMUUID: i.VMUUID,
				ProviderID: "zstack://" + string(platform) + "/" + i.VMUUID, Condition: "Provisioned"}
			for _, kind := range sequence(scenario) {
				if kind == "Restarted" {
					pod = uid()
				}
				step := expectedEvent(kind, i, g.VMUUID, pod)
				step.At = next()
				v.Events = append(v.Events, step)
			}
			vms = append(vms, instance{i.VMUUID, id(), env.AccountUUID, i.Name, i.MachineUID, running})
			v.After = snapshot{next(), slices.Clone(vms)}
			y.Cases = append(y.Cases, v)
		}
		y.Cleanup = retirement{next(), g.VMUUID, g.RootUUID, g.OwnerUID, "Destroyed", "Deleted"}
		t.Targets = append(t.Targets, x)
		r.Results = append(r.Results, y)
	}
	b, _ := json.Marshal(t)
	r.TargetSHA256 = checksum(b)
	return t, r
}

func TestSubmissionProtocol(t *testing.T) {
	x, y := syntheticPair()
	a, _ := json.Marshal(x)
	b, _ := json.Marshal(y)
	var tx campaign
	var ry report
	if !decode(a, &tx) || !decode(b, &ry) || !verify(tx, ry, synthetic, checksum(a)) {
		t.Fatal("valid fixture rejected")
	}
	if verify(tx, ry, live, checksum(a)) {
		t.Fatal("synthetic passed live gate")
	}
	for _, raw := range []string{`{"Create":1,"Create":1}`, `{"Other":0,"extra":2}`, `{"other":1}`} {
		if decode([]byte(raw), &counts{}) {
			t.Fatal("ambiguous keys accepted")
		}
	}
}

func TestSubmissionEarlierRestart(t *testing.T) {
	x, y := syntheticPair()
	r := &y.Results[1].Cases[1]
	extra := expectedEvent(earlierRestarted, r.Original, "", "aaaaaaaa-1111-4444-bbbb-000000000001")
	extra.At = r.Events[3].At.Add(time.Millisecond)
	r.Events = slices.Insert(r.Events, 4, extra)
	for n := 5; n < len(r.Events) && r.Events[n].Kind != "Restarted"; n++ {
		if r.Events[n].PodUID != "" {
			r.Events[n].PodUID = extra.PodUID
		}
	}
	if !verify(x, y, synthetic, y.TargetSHA256) {
		t.Fatal("verified prior restart rejected")
	}
	r.Events[4].PodUID = r.Events[0].PodUID
	if verify(x, y, synthetic, y.TargetSHA256) {
		t.Fatal("unchanged controller accepted as restarted")
	}
	r.Events[4] = extra
	r.Events = slices.Delete(r.Events, 9, 10)
	if verify(x, y, synthetic, y.TargetSHA256) {
		t.Fatal("first restart substituted for post-clear restart")
	}
}

func TestSubmissionFaults(t *testing.T) {
	tests := map[string]func(*recovery){
		"null guard":          func(r *recovery) { r.After.Instances[2] = instance{} },
		"empty VM row":        func(r *recovery) { r.Before.Instances[0] = instance{} },
		"clock offset":        func(r *recovery) { r.After.At = r.After.At.In(time.FixedZone("east", 3600)) },
		"unobserved job":      func(r *recovery) { r.JobUUID = "" },
		"actor":               func(r *recovery) { r.ActorUUID = r.JobUUID },
		"changed binding":     func(r *recovery) { r.Recovered.BindingSHA256 = r.Original.JournalSHA256 },
		"new machine":         func(r *recovery) { r.Recovered.MachineUID = r.Original.InfrastructureUID },
		"no status":           func(r *recovery) { r.StatusVMUUID = "" },
		"wrong backend":       func(r *recovery) { r.ProviderID = "zstack://zsvirt/" + r.StatusVMUUID },
		"early drop":          func(r *recovery) { r.Events[3].At = r.Events[1].At },
		"duplicate":           func(r *recovery) { r.After.Instances = append(r.After.Instances, r.After.Instances[0]) },
		"missing baseline":    func(r *recovery) { r.Before.Instances = nil },
		"missing count":       func(r *recovery) { r.Gateway.Claim = nil },
		"destroy":             func(r *recovery) { *r.Platform.Destroy = 1 },
		"resubmit":            func(r *recovery) { *r.Gateway.Create = 2 },
		"claim":               func(r *recovery) { *r.Platform.Claim = 1 },
		"unclassified":        func(r *recovery) { *r.Gateway.Other = 1 },
		"same pod":            func(r *recovery) { r.Events[4].PodUID = r.Events[0].PodUID },
		"not waiting":         func(r *recovery) { r.Events[7].Condition = "ProvisioningBlocked" },
		"one empty":           func(r *recovery) { r.Events = slices.Delete(r.Events, 6, 7) },
		"own tag":             func(r *recovery) { r.Events[8].SourceVMUUID = r.StatusVMUUID },
		"no alert":            func(r *recovery) { r.Events[9].Condition = "" },
		"never restored":      func(r *recovery) { r.Events[10].Kind = "Foreign" },
		"guard changed":       func(r *recovery) { r.After.Instances[2].OwnerUID = r.Original.MachineUID },
		"unexplained removal": func(r *recovery) { r.After.Instances = r.After.Instances[1:] },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			x, y := syntheticPair()
			mutate(&y.Results[0].Cases[2])
			if verify(x, y, synthetic, y.TargetSHA256) {
				t.Fatal("invalid recovery accepted")
			}
		})
	}
}

func TestSubmissionScope(t *testing.T) {
	tests := map[string]func(*report){
		"missing backend": func(y *report) { y.Results = y.Results[:1] },
		"mixed campaign": func(y *report) {
			_, z := syntheticPair()
			z.Results[1].Environment.Scope.Project = "other"
			y.Results[1] = z.Results[1]
		},
		"scope":            func(y *report) { y.Results[0].Environment.Scope.ConnectionID = "replacement" },
		"missing loss":     func(y *report) { y.Results[1].Cases = y.Results[1].Cases[1:] },
		"lost without job": func(y *report) { y.Results[1].Cases[1].Events[4].TaskID = "" },
		"never cleared":    func(y *report) { y.Results[1].Cases[1].Events[6].Condition = "" },
		"wrong root":       func(y *report) { y.Results[0].Cleanup.RootUUID = y.Results[0].Cleanup.VMUUID },
		"orphan":           func(y *report) { y.Results[0].Cleanup.RootState = "Ready" },
		"hash":             func(y *report) { y.TargetSHA256 = checksum(nil) },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			x, y := syntheticPair()
			hash := y.TargetSHA256
			mutate(&y)
			if verify(x, y, synthetic, hash) {
				t.Fatal("invalid campaign accepted")
			}
		})
	}
}

func TestSubmissionApproval(t *testing.T) {
	x, y := syntheticPair()
	h := y.TargetSHA256
	for _, bad := range []string{"01.2.3", "1.2.3.4.5", "1.02.3", "1.2", "1.0.0.09"} {
		e := x.Targets[0].Environment
		e.ServerVersion = bad
		if e.valid(c.Cloud) {
			t.Fatal("noncanonical version accepted")
		}
	}
	x.Targets[1].Environment.Scope.ConnectionID = x.Targets[0].Environment.Scope.ConnectionID
	y.Results[1].Environment = x.Targets[1].Environment
	if verify(x, y, synthetic, h) {
		t.Fatal("shared connection accepted")
	}
}

func TestSubmissionIndex(t *testing.T) {
	x, _ := syntheticPair()
	dir := t.TempDir()
	imports := map[string]installation{}
	for _, target := range x.Targets {
		e := target.Environment
		p := string(e.Scope.Platform)
		raw, err := json.Marshal(map[string]string{"namespaceUID": e.ManagementUID})
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, "edge-"+p+".json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
		i := installation{Platform: p, ServerVersion: e.ServerVersion, Project: e.Scope.Project,
			ConnectionID: e.Scope.ConnectionID, Namespace: e.Scope.Namespace}
		i.Management.Mode = "EdgeKVM"
		i.Management.SiteEvidenceDigest = "sha256:" + checksum(raw)
		imports[p] = i
	}
	b, err := json.Marshal(map[string]any{"imports": imports})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "index.json")
	if err = os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	pin := checksum(b)
	x.CandidateSHA256 = pin
	if !indexMatches(x, path, pin) || indexMatches(x, path, checksum(nil)) {
		t.Fatal("candidate digest check failed")
	}
	x.Targets[0].Environment.ManagementUID = x.Targets[1].Environment.ManagementUID
	if indexMatches(x, path, pin) {
		t.Fatal("edge identity replaced")
	}
}
