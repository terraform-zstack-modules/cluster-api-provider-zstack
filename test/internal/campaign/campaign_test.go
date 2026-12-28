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

package campaign

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
)

// Only the projections read here are synthetic. They are not replayable
// field inputs and never authorize a live run.

const imageKey = "Image"
const platformKey = "Platform"

type fixture struct {
	f files
	p enrollment
	r replay
}

func fp(s string) string { return sha([]byte(s)) }
func id(n int) string    { return fmt.Sprintf("%08x-0000-4000-8000-000000000001", n) }
func at(n int) time.Time { return time.Unix(1700000000+int64(n), 0).UTC() }
func zero() *int         { return new(int) }
func encoded(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}
func (x fixture) receipt(key, pkg, test string, names ...string) {
	slices.Sort(names)
	text := make([]string, 0, len(names)+3)
	text = append(text, pkg, test, "pass")
	for _, n := range names {
		text = append(text, n+"="+sha(x.f[n]))
	}
	x.r.Tests[key] = fp(strings.Join(text, "\n"))
}
func example(platform string) fixture {
	q := func(text string) string { return prefix + fp(text) }
	x := fixture{f: files{}, r: replay{Tests: map[string]string{}}}
	s := seal{Platform: platform, ServerVersion: "1.2.3.4", SDK: "v0.0.10", Template: q("template"), Manager: q("management"),
		Node: q("node"), NetworkType: "L3BasicNetwork", Channel: "UserData", ConnectionID: "conn", Project: "project", Namespace: "ns",
		ImageID: fp("image")[:32], NetworkID: fp("network")[:32], AccountUUID: fp("acct")[:32]}
	if platform == virt {
		s.SDK = "v1.2.0"
	}
	e := edge{platform, s.ConnectionID, s.Project, s.ServerVersion, edgeMode, s.Manager, q("bundle"), readyState, id(2), id(1), q("capture")}
	x.f[edgeFile(cloud)], x.f[edgeFile(virt)] = []byte("{}"), []byte("{}")
	x.f[edgeFile(platform)] = encoded(e)
	src := source{Platform: platform, ConnectionID: s.ConnectionID, Namespace: s.Namespace,
		Project: s.Project, ServerVersion: s.ServerVersion}
	src.Management.Mode, src.Management.SourceDigest = edgeMode, s.Manager
	src.Management.SiteEvidenceDigest = prefix + sha(encoded(e))
	src.Node.SourceDigest, src.Node.ImageID, src.Node.State, src.Node.Visible = s.Node, s.ImageID, e.State, true
	i := candidate{Version: "v0.2.0", SDK: map[string]string{"github.com/zstackio/zstack-sdk-go-v2": "v0.0.10",
		"github.com/terraform-zstack-modules/zsphere-sdk-go": "v1.2.0"}, Templates: map[string]string{platform: s.Template},
		Plugins: map[string]string{"calico.yaml": q("cni")}, Imports: map[string]source{platform: src}}
	i.Management.FileDigest, i.Management.BundleDigest, i.Node.FileDigest = s.Manager, e.BundleDigest, s.Node
	i.Node.Kubernetes = "v1.37.4"
	x.f[indexFile] = encoded(i)
	s.CandidateSHA256 = sha(encoded(i))
	x.p = enrollment{Schema: "synthetic", Target: s, SecurityManagement: fp("manager"), Preload: fp("cache"), CNI: q("cni"),
		Networks: []string{"10.42.0.0/24"}, ManagerBytes: 256, NodeBytes: 1024,
		Listener: listener{fp("target"), fp("owner"), fp("client"), fp("old"), fp("new")}}
	x.f[planFile] = encoded(x.p)
	x.r.Head = sha(x.f[planFile])
	x.specials(e)
	x.endpoint()
	return x
}
func (x fixture) specials(e edge) {
	s := x.p.Target
	env := map[string]any{"Scope": s, "ServerVersion": s.ServerVersion, "AccountUUID": s.AccountUUID, "ManagementUID": e.NamespaceUID}
	entries := make([]any, 2)
	pos := 0
	if s.Platform == virt {
		pos = 1
	}
	entries[pos] = map[string]any{"Environment": env}
	for _, k := range []string{"submission", cancelKey} {
		a, b := k+".target.json", k+".evidence.json"
		x.f[a] = encoded(map[string]any{"CandidateSHA256": s.CandidateSHA256, "Targets": entries})
		x.f[b] = encoded(k)
		name := "TestSubmissionEvidence"
		if k == cancelKey {
			name = "TestCancelEvidence"
		}
		x.receipt(k, "e2e/faults", name, a, b, indexFile, edgeFile(cloud), edgeFile(virt))
	}
	entries[pos] = map[string]string{platformKey: s.Platform, "Management": x.p.SecurityManagement, "Candidate": s.CandidateSHA256}
	x.f["security.target.json"], x.f["security.evidence.json"] = encoded(entries), encoded("data")
	x.receipt("security", "e2e/security", "TestSecurityEvidence", "security.target.json", "security.evidence.json")
	paths := []string{"fleet/cloud.target.json", "fleet/cloud.evidence.json", "fleet/zsvirt.target.json", "fleet/zsvirt.evidence.json"}
	for _, path := range paths {
		x.f[path] = encoded("data")
	}
	x.f["fleet/"+s.Platform+".target.json"] = encoded(map[string]any{"Site": map[string]any{
		"Edge": e, "ScopeA": s, "CandidateDigest": prefix + s.CandidateSHA256}})
	x.receipt("fleet", "e2e/capacity", "TestFleetEvidence", paths...)
	cases := make([]diagnosis, 0, 4)
	object := id(90001)
	if s.Platform == virt {
		object = id(90002)
	}
	for _, reason := range []string{"NetworkUnknown", "JoinExpired", "PermissionDenied", "IdentityConflict"} {
		c := metav1.Condition{Type: readyState, Status: metav1.ConditionFalse, Reason: reason, ObservedGeneration: 2}
		b := cluster.DiagnoseConditions("fixture", 2, []metav1.Condition{c}).Blockers[0]
		cases = append(cases, diagnosis{object, 2, c, b, fp(s.Platform + reason)})
	}
	x.f["diagnostics.json"] = encoded(map[string]any{"Target": s, "Cases": cases, imageKey: imageExample(s.Platform)})
}
func (x fixture) endpoint() {
	l := x.p.Listener
	phases := []string{"listening", member, "attach", member, member, "switch", member, "detach"}
	sets := [][]string{{}, {l.Old}, {l.Old}, {l.Old, l.New}, {l.New}, {l.New}, {}, {}}
	es := make([]event, 0, len(phases))
	for j, k := range phases {
		ev := event{At: at(10 * j), Phase: k, Platform: x.p.Target.Platform, Target: l.Target, Owner: l.Owner, Client: l.Client,
			Revision: fmt.Sprint([]int{1, 2, 2, 3, 4, 4, 5, 5}[j]), Members: sets[j], Retained: true, Result: zero()}
		if k == "switch" {
			ev.Timeline = &timeline{Samples: []sample{{at(21), at(22), zero()}, {at(41), at(42), zero()}}}
		}
		es = append(es, ev)
	}
	x.f["cutover.json"] = encoded(map[string]any{"Target": x.p.Target, "Events": es})
}
func (x *fixture) add(outcome string, change func(*round)) {
	n := x.r.Count + 1
	path := fmt.Sprintf("rounds/%06d/", n)
	stamp := func(offset int) time.Time { return at(100*n + offset) }
	token := func(label string) string { return fp(x.p.Target.Platform + path + label) }
	id := x.object
	r := round{ManagerID: id(100 * n), NamespaceUID: id(100*n + 1), BootID: id(100*n + 2), RebootID: id(100*n + 3),
		RecoveredNamespaceUID: id(100*n + 1), CloneUID: id(100*n + 4), ManagementBytes: 256, NodeBytes: 1024,
		ManagerImport: time.Minute, NodeImport: time.Minute, Cold: stamp(1), Ready: stamp(9), Submitted: stamp(10),
		API: stamp(14), CNI: stamp(17), Bootstrap: token("boot"), ManagementHealth: token("ready"), CNIDigest: x.p.CNI,
		Peak:   peak{stamp(7), 100, 123, 456},
		Access: audit{id(100*n + 5), token("vip"), token("cert"), token("allow"), token("deny"), 200, 403, zero()},
		Offline: offline{[]string{"DHCP", "Userdata"}, x.p.Preload, token("fence"), token("pull"), token("ssh"), x.p.Networks,
			zero(), zero(), zero(), zero(), zero(), zero(), 1}}
	p := map[string]string{"Frontend": fp("lb"), "Network": fp("net"), imageKey: fp("img"), "Data": fp("data")}
	r.Deletion = closing{r.Access.ClusterUID, "Delay", token("del"), stamp(90), stamp(95), nil, p, p, zero(), zero(), zero(), zero()}
	a := attempt{Number: n, Target: x.p.Target, Previous: x.r.Head, ID: id(5000 + n), SourceDigest: token("source"),
		Outcome: outcome, From: stamp(0), Until: stamp(99)}
	var prev attempt
	if n > 1 {
		if !strictJSON(x.f[fmt.Sprintf("rounds/%06d/record.json", n-1)], &prev) {
			panic("bad fixture")
		}
		if prev.Outcome != passed {
			a.RetryFor = prev.ID
		}
	}
	if outcome == passed {
		x.journey(path, &r, n)
		if change != nil {
			change(&r)
		}
		a.Record = &r
	} else {
		a.Failure = "Boot"
		a.FailedClosure = &reconciliation{stamp(98), token("failure-audit"), zero(), zero()}
	}
	x.f[path+"record.json"] = encoded(a)
	if outcome == passed {
		x.receipt(path, "workload/scale", "TestScaleEvidence", path+"record.json",
			path+"scale.target.json", path+"scale.evidence.json")
	}
	x.r.Count = n
	x.r.Head = sha(encoded(a))
}
func (x fixture) object(n int) string {
	if x.p.Target.Platform == virt {
		n += 100000
	}
	return id(n)
}
func (x fixture) journey(path string, r *round, n int) {
	id := x.object
	s := x.p.Target
	x.f[path+"scale.target.json"] = encoded(map[string]string{platformKey: s.Platform, "ClusterUID": r.Access.ClusterUID,
		"EndpointSHA256": r.Access.EndpointSHA256})
	var j struct{ Initial, Expanded, Final stage }
	j.Initial.Report.ObservedAt = at(n*100 + 20)
	j.Expanded.Report.ObservedAt = at(n*100 + 45)
	j.Final.Report.ObservedAt = at(n*100 + 75)
	for i := range 4 {
		vm := fp(fmt.Sprintf("%s%s-%d", s.Platform, path, i))[:32]
		machine := id(100*n + 10 + i)
		m := cluster.MemberStatus{MachineUID: types.UID(machine), NodeUID: types.UID(id(100*n + 20 + i)), NodeName: "node-" + vm,
			ProviderID: "zstack://" + s.Platform + "/" + vm, VMRunning: true, NodeReady: true, NodeRefVerified: true, WorkerEligible: true}
		j.Expanded.Report.Members = append(j.Expanded.Report.Members, m)
		r.Deletion.Recycled = append(r.Deletion.Recycled, pair{machine, vm, fp(vm)[:32], s.AccountUUID, "Destroyed", "Deleted"})
	}
	x.f[path+"scale.evidence.json"] = encoded(j)
}
func (x fixture) valid() bool {
	_, err := verify(x.f, x.p, x.r, sha(x.f[planFile]))
	return err == nil
}
func TestSequence(t *testing.T) {
	for _, platform := range []string{cloud, virt} {
		x := example(platform)
		x.add(passed, nil)
		x.add("Failed", nil)
		x.add(passed, nil)
		if x.valid() {
			t.Fatal("failure did not reset streak")
		}
		x.add(passed, nil)
		x.add(passed, nil)
		if !x.valid() {
			t.Fatal("three fresh successes after a recorded failure rejected")
		}
		x.add("Blocked", nil)
		if x.valid() {
			t.Fatal("blocked attempt hidden")
		}
	}
}
func TestReject(t *testing.T) {
	for name, change := range map[string]func(*round){
		"no User Data":         func(r *round) { r.Offline.Services = []string{"DHCP"} },
		"extra cache":          func(r *round) { *r.Offline.AdditionalCache = 1 },
		"missing control":      func(r *round) { r.Offline.SSHInits = nil },
		"external":             func(r *round) { *r.Offline.PublicDependencies = 1 },
		"residue":              func(r *round) { *r.Deletion.Unexplained = 1 },
		"wrong term":           func(r *round) { r.Deletion.Recycled[1].RootState = readyState },
		"boot reused":          func(r *round) { r.RebootID = r.BootID },
		"substituted endpoint": func(r *round) { r.Access.EndpointSHA256 = fp("substitute") },
		"wrong image":          func(r *round) { r.NodeBytes++ },
		"peak after ready":     func(r *round) { r.Peak.At = r.API },
	} {
		x := example(cloud)
		x.add(passed, change)
		x.add(passed, nil)
		x.add(passed, nil)
		if x.valid() {
			t.Error(name)
		}
	}
}
func TestSources(t *testing.T) {
	x := example(cloud)
	for range 3 {
		x.add(passed, nil)
	}
	if !x.valid() {
		t.Fatal("positive fixture rejected")
	}
	for k, b := range x.f {
		if k == planFile {
			continue
		}
		x.f[k] = []byte("null")
		if x.valid() {
			t.Error("missing or wrong source", k)
		}
		x.f[k] = b
	}
	x.f["cutover.json"] = []byte(strings.Replace(string(x.f["cutover.json"]), x.p.Listener.Client, fp("wrong"), 1))
	if x.valid() {
		t.Fatal("client replacement accepted")
	}
}
func TestDoNotPublishFixture(t *testing.T) {
	x := example(cloud)
	for range 3 {
		x.add(passed, nil)
	}
	root := t.TempDir()
	if os.Chmod(root, 0700) != nil {
		t.Fatal("private directory unavailable")
	}
	x.r.Files = map[string]string{}
	for k, b := range x.f {
		path := filepath.Join(root, k)
		if os.MkdirAll(filepath.Dir(path), 0700) != nil || os.WriteFile(path, b, 0600) != nil {
			t.Fatal("fixture unavailable")
		}
		x.r.Files[k] = sha(b)
	}
	data := encoded(x.r)
	if os.WriteFile(filepath.Join(root, reportFile), data, 0600) != nil {
		t.Fatal("receipt unavailable")
	}
	var original replay
	if !(files{}).load(root, sha(data), &original) {
		t.Fatal("broken fixture")
	}
	if _, err := Verify(root, cloud, sha(x.f[planFile]), sha(data)); err == nil {
		t.Fatal("synthetic campaign was published")
	}
}

func TestIncompleteCleanup(t *testing.T) {
	x := example(cloud)
	x.add("Blocked", nil)
	k := "rounds/000001/record.json"
	var a attempt
	if !strictJSON(x.f[k], &a) {
		t.Fatal("failed attempt")
	}
	*a.FailedClosure.Pending = 1
	x.f[k] = encoded(a)
	x.r.Head = sha(x.f[k])
	for range 3 {
		x.add(passed, nil)
	}
	if x.valid() {
		t.Fatal("unreconciled blocked attempt accepted")
	}
}

func TestIndependentReports(t *testing.T) {
	c, z := example(cloud), example(virt)
	for range 3 {
		c.add(passed, nil)
		z.add(passed, nil)
	}
	delete(z.f, "rounds/000003/scale.evidence.json")
	r, err := verify(c.f, c.p, c.r, sha(c.f[planFile]))
	if err != nil || z.valid() || r.Platform != cloud || len(r.Rounds) != 3 || r.Rounds[2].Recycled != 4 ||
		r.Rounds[2].ColdToReady != 8*time.Second || r.ManagerBytes != 256 || r.Rounds[0].MilliCPU != 100 {
		t.Fatal("missing peer evidence changed an independent conclusion")
	}
}

func TestSpecialistRebinding(t *testing.T) {
	const crossProject = "foreign project"
	for _, field := range []string{"candidate", "edge boot", crossProject, "approval"} {
		x := example(cloud)
		for range 3 {
			x.add(passed, nil)
		}
		s := x.p.Target
		switch field {
		case "candidate", crossProject:
			original, replacement := s.CandidateSHA256, fp("other release")
			if field == crossProject {
				original, replacement = s.Project, "other"
			}
			file := "submission.target.json"
			x.f[file] = []byte(strings.ReplaceAll(string(x.f[file]), original, replacement))
			x.receipt("submission", "e2e/faults", "TestSubmissionEvidence", file, "submission.evidence.json", indexFile, edgeFile(cloud), edgeFile(virt))
		case "edge boot":
			file := "fleet/cloud.target.json"
			x.f[file] = []byte(strings.ReplaceAll(string(x.f[file]), id(2), id(8)))
			x.receipt("fleet", "e2e/capacity", "TestFleetEvidence", file, "fleet/cloud.evidence.json",
				"fleet/zsvirt.target.json", "fleet/zsvirt.evidence.json")
		case "approval":
			x.r.Head = fp("another attempt")
		}
		if x.valid() {
			t.Error("accepted mismatched independent source", field)
		}
	}
}

func TestGapBounds(t *testing.T) {
	bad := 1
	log := timeline{Samples: []sample{{at(10), at(11), zero()}, {at(20), at(21), &bad}, {at(30), at(31), zero()}}}
	check := func() bool { return log.valid(at(1), at(15), at(24), at(32)) }
	if check() {
		t.Fatal("hidden interruption")
	}
	log.Gaps = [][2]time.Time{{at(20), at(31)}}
	if check() {
		t.Fatal("underreported interruption")
	}
	log.Gaps[0][0] = at(10)
	if !check() {
		t.Fatal("observed gap rejected")
	}
}

// Join both sets of projections before creating the two local histories.
// Neither a caller-constructed report nor exported JSON is authoritative.
func linked(t *testing.T, reuse func(*round), copyCase func(*diagnosis)) (Summary, Summary) {
	t.Helper()
	a, b := example(cloud), example(virt)
	b.p.SecurityManagement = fp("other manager")
	b.p.Listener = listener{fp("ztarget"), fp("zowner"), fp("zclient"), fp("zold"), fp("znew")}
	var i, j candidate
	if json.Unmarshal(a.f[indexFile], &i) != nil || json.Unmarshal(b.f[indexFile], &j) != nil {
		t.Fatal("index fixture")
	}
	i.Imports[virt] = j.Imports[virt]
	i.Templates[virt] = j.Templates[virt]
	var all [2]any
	targets := map[string]any{"CandidateSHA256": sha(encoded(i))}
	for k, x := range []*fixture{&a, &b} {
		x.f[indexFile] = encoded(i)
		x.f[edgeFile(cloud)] = a.f[edgeFile(cloud)]
		x.f[edgeFile(virt)] = b.f[edgeFile(virt)]
		x.p.Target.CandidateSHA256 = sha(encoded(i))
		x.f[planFile] = encoded(x.p)
		x.r.Head = sha(x.f[planFile])
		var e edge
		if json.Unmarshal(x.f[edgeFile(x.p.Target.Platform)], &e) != nil {
			t.Fatal("edge fixture")
		}
		x.specials(e)
		x.endpoint()
		s := x.p.Target
		all[k] = map[string]string{platformKey: s.Platform, "Management": x.p.SecurityManagement, "Candidate": s.CandidateSHA256}
		var d struct{ Targets []any }
		if json.Unmarshal(x.f["submission.target.json"], &d) != nil {
			t.Fatal("submission fixture")
		}
		if k == 0 {
			targets["Targets"] = d.Targets
		} else {
			targets["Targets"].([]any)[k] = d.Targets[k]
		}
	}
	for _, x := range []*fixture{&a, &b} {
		for _, key := range []string{"submission", cancelKey} {
			x.f[key+".target.json"] = encoded(targets)
			x.receipt(key, "e2e/faults", "Test"+strings.ToUpper(key[:1])+key[1:]+"Evidence", key+".target.json", key+".evidence.json", indexFile, edgeFile(cloud), edgeFile(virt))
		}
		x.f["security.target.json"] = encoded(all)
		x.receipt("security", "e2e/security", "TestSecurityEvidence", "security.target.json", "security.evidence.json")
		x.f["fleet/cloud.target.json"] = a.f["fleet/cloud.target.json"]
		x.f["fleet/zsvirt.target.json"] = b.f["fleet/zsvirt.target.json"]
		x.receipt("fleet", "e2e/capacity", "TestFleetEvidence", "fleet/cloud.target.json", "fleet/cloud.evidence.json", "fleet/zsvirt.target.json", "fleet/zsvirt.evidence.json")
	}
	if copyCase != nil {
		var d struct {
			Target seal
			Cases  []diagnosis
			Image  imageProbe
		}
		if json.Unmarshal(b.f["diagnostics.json"], &d) != nil {
			t.Fatal("diagnostic fixture")
		}
		copyCase(&d.Cases[0])
		b.f["diagnostics.json"] = encoded(d)
	}
	b.add(passed, reuse)
	b.add(passed, nil)
	b.add(passed, nil)
	for range 3 {
		a.add(passed, nil)
	}
	report := func(x fixture) Summary {
		r, err := verify(x.f, x.p, x.r, sha(x.f[planFile]))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	return report(a), report(b)
}
func TestCompatible(t *testing.T) {
	a, b := linked(t, nil, nil)
	if !Compatible(a, b) || Compatible(b, a) {
		t.Fatal("independent platforms")
	}
	for _, mutate := range []func(*Summary){
		func(s *Summary) { s.CandidateSHA256 = fp("other release") },
		func(s *Summary) { s.receipts[3] = fp("different dual-platform evidence") },
		func(s *Summary) { s.Head = a.Head },
		func(s *Summary) { s.NodeBytes++ },
		func(s *Summary) { s.unique = nil },
	} {
		c := b
		mutate(&c)
		if Compatible(a, c) {
			t.Fatal("mismatched reports accepted")
		}
	}
	for _, reuse := range []func(*round){
		func(r *round) { r.BootID = id(102) },
		func(r *round) { r.Offline.Firewall = fp(cloud + "rounds/000001/fence") },
	} {
		x, y := linked(t, reuse, nil)
		if Compatible(x, y) {
			t.Fatal("cross-platform evidence reuse despite distinct heads")
		}
	}
}

func TestDiagnosisReuse(t *testing.T) {
	for _, reuse := range []func(*diagnosis){
		func(d *diagnosis) { d.SourceDigest = fp(cloud + "NetworkUnknown") },
		func(d *diagnosis) { d.UID = id(90001) },
	} {
		a, b := linked(t, nil, reuse)
		if Compatible(a, b) {
			t.Error("cross-platform diagnostic reuse accepted")
		}
	}
}
