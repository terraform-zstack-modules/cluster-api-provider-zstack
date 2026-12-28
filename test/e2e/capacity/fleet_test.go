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

package capacity

import (
	"encoding/json"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/util/validation"
	strict "sigs.k8s.io/json"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

var (
	uidPattern  = regexp.MustCompile("^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")
	uuidPattern = regexp.MustCompile("^[a-f0-9]{32}$")
)

func uid(id string) bool {
	return uidPattern.MatchString(id) && id != "00000000-0000-0000-0000-000000000000"
}

func uuid(id string) bool { return uuidPattern.MatchString(id) && id != strings.Repeat("0", 32) }

// The edge capture is generated independently by the trusted management operator.
type edge struct {
	Platform      contracts.Platform `json:"platform"`
	ConnectionID  string             `json:"connectionID"`
	Project       string             `json:"project"`
	ServerVersion string             `json:"serverVersion"`
	Mode          string             `json:"mode"`
	SourceDigest  string             `json:"sourceDigest"`
	BundleDigest  string             `json:"bundleDigest"`
	State         string             `json:"state"`
	BootID        string             `json:"bootID"`
	NamespaceUID  string             `json:"namespaceUID"`
	CaptureDigest string             `json:"captureDigest"`
}

type clusterScope struct {
	Namespace, ConnectionID, Project, AccountUUID, NetworkID string
	FrontendID, ListenerID, ReservationID, Host              string
	Port                                                     int
}

type scope struct {
	CandidateDigest              string
	Edge                         edge
	A, B                         string
	ScopeA, ScopeB               clusterScope
	VCPU, MemoryBytes, DiskBytes int64
}

type target struct {
	Site               scope
	InitialA, InitialB []member
	MaxGapSeconds      int
	From, Until        time.Time
	Rule               *limit
}

type member struct {
	ClusterUID, MachineUID, NodeUID, VMUUID, RootUUID, Address, Role, CreateID string
}

type snapshot struct {
	At                 time.Time
	ManagerUID, BootID string
	WorkersA, WorkersB int
	A, B               []member
	ProbeA, ProbeB     bool
	ScopeA, ScopeB     clusterScope
}

type mutation struct {
	At                                    time.Time
	ClusterUID, VMUUID, OperationID, Kind string
}

type load struct {
	At                                                time.Time
	ManagerUID, BootID                                string
	MilliCPU, MemoryBytes, DiskBytes, OOM, QueueNanos *int64
}

type evidence struct {
	Site                           scope
	Initial, Expanded, Final       snapshot
	Up, Down, AuditStart, AuditEnd time.Time
	Additional                     []member
	Writes                         []mutation
	Loads                          []load
	Actions                        []action
	Notices                        []notice
}

const (
	control = "ControlPlane"
	worker  = "Worker"
	create  = "Create"
	retire  = "Retire"
)

func subset(a, b []member) bool {
	for _, m := range a {
		if !slices.Contains(b, m) {
			return false
		}
	}
	return true
}

func (s snapshot) valid(site scope, n int) bool {
	if s.ScopeA != site.ScopeA || s.ScopeB != site.ScopeB {
		return false
	}
	if !s.ProbeA || !s.ProbeB || s.ManagerUID != site.Edge.NamespaceUID || s.BootID != site.Edge.BootID ||
		s.WorkersA != n || s.WorkersB != 2 {
		return false
	}
	seen := map[string]bool{site.Edge.NamespaceUID: true, site.Edge.BootID: true, site.ScopeA.Host: true,
		site.ScopeB.Host: true,
		site.A:           true, site.B: true}
	return group(s.A, site.A, n, seen) && group(s.B, site.B, 2, seen)
}

func address(value string) bool {
	ip, err := netip.ParseAddr(value)
	return err == nil && ip.Is4() && ip.IsGlobalUnicast()
}

func group(items []member, id string, n int, seen map[string]bool) bool {
	cp := 0
	for _, m := range items {
		if m.ClusterUID != id || !uid(m.MachineUID) || !uid(m.NodeUID) || !uuid(m.VMUUID) || !uuid(m.RootUUID) ||
			!uuid(m.CreateID) {
			return false
		}
		if !address(m.Address) {
			return false
		}
		for _, key := range []string{m.MachineUID, m.NodeUID, m.VMUUID, m.RootUUID, m.CreateID, m.Address} {
			if seen[key] {
				return false
			}
			seen[key] = true
		}
		switch m.Role {
		case control:
			cp++
		case worker:
		default:
			return false
		}
	}
	return cp == 1 && len(items) == n+1
}

var version = regexp.MustCompile("^(0|[1-9][0-9]*)([.](0|[1-9][0-9]*)){2,3}$")
var sha = regexp.MustCompile("^sha256:[a-f0-9]{64}$")

func digest(value string) bool {
	return sha.MatchString(value) && value != "sha256:"+strings.Repeat("0", 64)
}

func (c clusterScope) valid() bool {
	addr, err := netip.ParseAddr(c.Host)
	if err != nil || !addr.Is4() || !addr.IsGlobalUnicast() || c.Port != 6443 {
		return false
	}
	for _, value := range []string{c.ConnectionID, c.Project, c.FrontendID, c.ListenerID, c.ReservationID} {
		if strings.TrimSpace(value) == "" {
			return false
		}
	}
	return len(validation.IsDNS1123Label(c.Namespace)) == 0 && uuid(c.AccountUUID) && uuid(c.NetworkID)
}

func (s scope) valid(platform contracts.Platform) bool {
	e, a, b := s.Edge, s.ScopeA, s.ScopeB
	if e.Platform != platform || e.ConnectionID != a.ConnectionID || e.Project != a.Project ||
		!version.MatchString(e.ServerVersion) || e.Mode != "EdgeKVM" || e.State != "Ready" {
		return false
	}
	if !digest(s.CandidateDigest) || !digest(e.SourceDigest) || !digest(e.BundleDigest) || !digest(e.CaptureDigest) {
		return false
	}
	if !a.valid() || !b.valid() || a.Host == b.Host || a.FrontendID == b.FrontendID ||
		a.ListenerID == b.ListenerID || a.ReservationID == b.ReservationID {
		return false
	}
	return uid(e.NamespaceUID) && uid(e.BootID) && e.NamespaceUID != e.BootID && uid(s.A) && uid(s.B) && s.A != s.B &&
		s.A != e.NamespaceUID && s.B != e.NamespaceUID && s.VCPU > 0 && s.VCPU < 1<<20 && s.MemoryBytes > 0 && s.DiskBytes > 0
}

func distinct(first, second evidence) bool {
	a, b := first.Site, second.Site
	ids := map[string]bool{}
	for _, m := range slices.Concat(first.Expanded.A, first.Expanded.B, first.Additional) {
		for _, id := range []string{m.MachineUID, m.NodeUID, m.VMUUID, m.RootUUID, m.CreateID} {
			ids[id] = true
		}
	}
	for _, m := range slices.Concat(second.Expanded.A, second.Expanded.B, second.Additional) {
		if ids[m.MachineUID] || ids[m.NodeUID] || ids[m.VMUUID] || ids[m.RootUUID] || ids[m.CreateID] {
			return false
		}
	}
	if a.CandidateDigest != b.CandidateDigest || a.Edge.SourceDigest != b.Edge.SourceDigest ||
		a.Edge.BundleDigest != b.Edge.BundleDigest || a.Edge.CaptureDigest == b.Edge.CaptureDigest {
		return false
	}
	for _, key := range []string{a.Edge.NamespaceUID, a.Edge.BootID, a.A, a.B} {
		if slices.Contains([]string{b.Edge.NamespaceUID, b.Edge.BootID, b.A, b.B}, key) {
			return false
		}
	}
	for _, c := range []clusterScope{a.ScopeA, a.ScopeB} {
		if c.ConnectionID == b.ScopeA.ConnectionID || c.ConnectionID == b.ScopeB.ConnectionID {
			return false
		}
	}
	return true
}

func (e evidence) stages(t target) bool {
	i, x, f := e.Initial, e.Expanded, e.Final
	if t.From.IsZero() || i.At.Before(t.From) || f.At.After(t.Until) || e.AuditStart.IsZero() ||
		e.AuditStart.After(i.At) || e.AuditEnd.Before(f.At) {
		return false
	}
	if !i.At.Before(e.Up) || !e.Up.Before(x.At) || !x.At.Before(e.Down) || !e.Down.Before(f.At) {
		return false
	}
	return i.valid(e.Site, 2) && x.valid(e.Site, 3) && f.valid(e.Site, 1) &&
		len(t.InitialA) == 3 && len(t.InitialB) == 3 && subset(i.A, t.InitialA) && subset(i.B, t.InitialB) &&
		subset(i.B, x.B) && subset(i.B, f.B) && subset(i.A, x.A) && subset(f.A, x.A)
}

func (e evidence) changes() bool {
	expected := map[string]string{}
	for _, m := range e.Expanded.A {
		if !slices.Contains(e.Initial.A, m) {
			expected[create+m.VMUUID] = create
		}
		if !slices.Contains(e.Final.A, m) {
			expected[retire+m.VMUUID] = retire
		}
	}
	actions := map[string]action{}
	for _, a := range e.Actions {
		actions[a.ID] = a
	}
	last := e.Initial.At
	for _, w := range e.Writes {
		key := w.Kind + w.VMUUID
		a, ok := actions[w.OperationID]
		if !ok || w.ClusterUID != e.Site.A || expected[key] != w.Kind || w.Kind == "" || w.At.Before(last) ||
			a.ClusterUID != w.ClusterUID || a.VMUUID != w.VMUUID || a.Kind != w.Kind || !a.CompletedAt.Equal(w.At) {
			return false
		}
		start, end := e.Up, e.Expanded.At
		if w.Kind == retire {
			start, end = e.Down, e.Final.At
		}
		if a.EnqueuedAt.Before(start) || w.At.Before(start) || w.At.After(end) {
			return false
		}
		last = w.At
		delete(expected, key)
	}
	return len(expected) == 0
}

type peak struct {
	Value int64
	At    time.Time
}

func (p *peak) record(value int64, at time.Time) {
	if p.At.IsZero() || value > p.Value {
		*p = peak{value, at}
	}
}

type usage struct {
	Start, End                                        time.Time
	MilliCPU, MemoryBytes, DiskBytes, OOM, QueueNanos peak
}

func (l load) valid(s scope) bool {
	return !l.At.IsZero() && l.ManagerUID == s.Edge.NamespaceUID && l.BootID == s.Edge.BootID && l.MilliCPU != nil &&
		l.MemoryBytes != nil && l.DiskBytes != nil && l.OOM != nil && l.QueueNanos != nil && *l.QueueNanos >= 0 &&
		*l.MilliCPU >= 0 && *l.MilliCPU <= 1000*s.VCPU && *l.MemoryBytes > 0 && *l.MemoryBytes <= s.MemoryBytes &&
		*l.DiskBytes > 0 && *l.DiskBytes <= s.DiskBytes && *l.OOM >= 0
}

func (e evidence) peaks(gap int) ([]usage, bool) {
	if gap <= 0 || gap > int((1<<63-1)/time.Second) || len(e.Loads) == 0 || e.Loads[0].At.After(e.Initial.At) ||
		e.Loads[len(e.Loads)-1].At.Before(e.Final.At) {
		return nil, false
	}
	out := []usage{{Start: e.Initial.At, End: e.Up}, {Start: e.Up, End: e.Expanded.At},
		{Start: e.Expanded.At, End: e.Down}, {Start: e.Down, End: e.Final.At}}
	for i, l := range e.Loads {
		if !l.valid(e.Site) {
			return nil, false
		}
		if i > 0 {
			delta := l.At.Sub(e.Loads[i-1].At)
			if delta <= 0 || delta > time.Duration(gap)*time.Second {
				return nil, false
			}
		}
		for k := range out {
			p := &out[k]
			if l.At.Before(p.Start) || l.At.After(p.End) || l.At.Equal(p.End) && k < len(out)-1 {
				continue
			}
			p.MilliCPU.record(*l.MilliCPU, l.At)
			p.MemoryBytes.record(*l.MemoryBytes, l.At)
			p.DiskBytes.record(*l.DiskBytes, l.At)
			p.OOM.record(*l.OOM, l.At)
			p.QueueNanos.record(*l.QueueNanos, l.At)
		}
	}
	for _, p := range out {
		if p.MilliCPU.At.IsZero() {
			return nil, false
		}
	}
	return out, true
}

type report struct {
	Platform                     contracts.Platform
	VCPU, MemoryBytes, DiskBytes int64
	Stages                       []usage
	Latency                      latency
}

func evaluate(t target, e evidence, platform contracts.Platform) (report, bool) {
	if !t.Site.valid(platform) || t.Site != e.Site || !e.stages(t) || !e.changes() {
		return report{}, false
	}
	stages, ok := e.peaks(t.MaxGapSeconds)
	if !ok {
		return report{}, false
	}
	l, ok := measure(t, e)
	return report{platform, t.Site.VCPU, t.Site.MemoryBytes, t.Site.DiskBytes, stages, l}, ok
}

func decode(path string, dst any) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 16<<20 {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	issues, err := strict.UnmarshalStrict(data, dst)
	return err == nil && len(issues) == 0
}

func TestFleetEvidence(t *testing.T) {
	dir, ok := os.LookupEnv("CAPZ_FLEET_DIR")
	if !ok {
		t.Skip("protected dual-platform evidence required")
	}
	if dir == "" {
		t.Fatal("missing protected directory")
	}
	var cloud evidence
	var approval *limit
	for _, platform := range []contracts.Platform{contracts.Cloud, contracts.ZSvirt} {
		t.Run(string(platform), func(t *testing.T) {
			var targetFile target
			var run evidence
			prefix := dir + "/" + string(platform)
			if !decode(prefix+".target.json", &targetFile) || !decode(prefix+".evidence.json", &run) {
				t.Fatal("unavailable or invalid fleet inputs")
			}
			if platform == contracts.Cloud {
				cloud = run
				approval = targetFile.Rule
			} else if !distinct(cloud, run) {
				t.Fatal("reused platform or cluster identity")
			}
			r, valid := evaluate(targetFile, run, platform)
			if !valid {
				t.Fatal("unverified scope, inventory, timing, metrics or event ledger")
			}
			summary, err := json.Marshal(r)
			if err != nil {
				t.Fatal("unavailable report")
			}
			t.Log(string(summary))
			if r.Latency.Outcome != passed {
				t.Error(r.Latency.Outcome)
			}
			if !sameHardLimit(approval, targetFile.Rule) {
				t.Error("both platforms require the same EveryAction approval")
			}
		})
	}
}

func TestPrivateInput(t *testing.T) {
	dir := t.TempDir()
	file := dir + "/evidence"
	link := dir + "/alias"
	if err := os.WriteFile(file, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	var out evidence
	if decode(link, &out) {
		t.Fatal("evidence symlink accepted")
	}
	if err := os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	}
	if decode(file, &out) {
		t.Fatal("public evidence accepted")
	}
}

func TestStrictEvidence(t *testing.T) {
	s, e := synthetic(contracts.Cloud)
	path := t.TempDir() + "/sample.json"
	data, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"", "Site", "Unexpected"} {
		raw := data
		if field != "" {
			raw = append([]byte("{\""+field+"\":{},"), data[1:]...)
		}
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		var run evidence
		ok := decode(path, &run)
		if ok != (field == "") {
			t.Fatal("unexpected evidence decoder decision")
		}
		if ok {
			r, valid := evaluate(s, run, contracts.Cloud)
			if !valid || r.Latency.Outcome != unsigned {
				t.Fatal("unsigned evidence did not round trip")
			}
		}
	}
}
