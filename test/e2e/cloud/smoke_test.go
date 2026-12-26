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

package cloud

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/types"
	strict "sigs.k8s.io/json"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/templates/addons/cni"
)

// Private values are hashed at the collection boundary, never by this test.
// No free-form messages, cloud IDs, raw addresses, kubeconfigs or credentials.
type smoke struct {
	Mode                                                                 string
	Management, Node                                                     image
	ManagementReportSHA256                                               string
	EgressFenced, ExternalBlocked, CacheClean, ControlServicesReady      bool
	PublicPulls, ExternalDependencies, SSHInitializations                int
	Namespace, ClusterUID, InfrastructureUID, Request, Endpoint, Version string
	SubmittedAt, APIAt, CNIAt                                            time.Time
	CNIManifest                                                          string
	ReadyAtCNI                                                           int
	Access                                                               access
	Nodes                                                                []node
	Before, After, Repeat                                                observation
	Attempts                                                             []cluster.ProbeEvidence
	MaxAgeSeconds                                                        int
	NeverPull, OrdinaryPods, NoExternalCCM                               bool
	FirstResponseAt                                                      time.Time
	QueryProbeWrites                                                     int
	Negative                                                             []failure
	Deletion                                                             deletion
}

type image struct {
	Version, SHA256 string
	CompressedBytes int64
}

type access struct {
	ClusterUID, Endpoint, CA, DeliveredAudit, DeniedAudit string
	TargetTLS, WorkloadOnly, DeniedWithoutOutput          bool
}

type node struct {
	Machine, VM, Root, ProviderID, Node, NodeRef, Member string
	ControlPlane, Running, Ready, Verified, NoCloudTaint bool
	ReadyAt                                              time.Time
}

type observation struct {
	ClusterUID, Version string
	ObservedAt          time.Time
	Members             []string
	ProbeReason         string
	BusinessReady       bool
}

type failure struct {
	Namespace, ClusterUID, Object, Stage, Reason, Recovery, Inventory string
	Isolated, Injected, BusinessReady, Cleaned                        bool
	Deletion                                                          deletion
}

type deletion struct {
	ClusterUID, Policy                            string
	RequestedAt, VerifiedAt                       time.Time
	Authorized, ClusterGone, NoExpunge, ProbeGone bool
	Recycled                                      []pair
	Preserved                                     []baseline
	Unexplained                                   int
}

type pair struct {
	VM, Root, VMState, RootState string
	OwnershipVerified            bool
}

type baseline struct {
	Kind, Before, After string
}

const (
	destroyed  = "Destroyed"
	deleted    = "Deleted"
	synthetic  = "synthetic"
	live       = "cloud"
	identity   = "DuplicateProviderID"
	scheduling = "CloudInitializationPending"
)

// Only generate a public fixture from constants, never echo a field record.
func example() smoke {
	hash := func(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
	at := func(sec int) time.Time { return time.Unix(1700000000+int64(sec), 0).UTC() }
	uid := hash("cluster")
	host := hash("endpoint")
	e := smoke{Mode: synthetic, Management: image{"r1", hash("mgmt-image"), 101},
		Node:                   image{"n1", hash("node-image"), 102},
		ManagementReportSHA256: hash("management-report"), EgressFenced: true, ExternalBlocked: true, CacheClean: true,
		ControlServicesReady: true, Namespace: hash("main"), ClusterUID: uid,
		InfrastructureUID: hash("infra"), Request: hash("request"), Endpoint: host,
		Version: cni.Version, SubmittedAt: at(0), APIAt: at(5), CNIAt: at(8), CNIManifest: manifestDigest(), ReadyAtCNI: 0,
		Access:        access{uid, host, hash("ca"), hash("access"), hash("denied"), true, true, true},
		MaxAgeSeconds: 300, NeverPull: true, OrdinaryPods: true, NoExternalCCM: true, FirstResponseAt: at(24),
		Negative: []failure{
			{hash("ns-conflict"), hash("conflict"), hash("owner"), "Identity", identity, "VerifyIdentity",
				hash("inventory1"), true, true, false, true, deletion{}},
			{hash("ns-blocked"), hash("blocked"), hash("worker"), "Scheduling", scheduling, "ReplaceNode",
				hash("inventory2"), true, true, false, true, deletion{}},
		},
		Deletion: deletion{ClusterUID: uid, Policy: "Delay", RequestedAt: at(40), VerifiedAt: at(60),
			Authorized: true, ClusterGone: true, NoExpunge: true, ProbeGone: true}}
	members := make([]string, 0, 3)
	for _, role := range []string{"cp", "worker-a", "worker-b"} {
		n := node{hash("machine" + role), hash("vm" + role), hash("root" + role), hash("provider" + role),
			hash("node" + role), hash("node" + role), hash("member" + role), role == "cp", true, true, true, true, at(14)}
		e.Nodes = append(e.Nodes, n)
		members = append(members, n.Member)
		e.Deletion.Recycled = append(e.Deletion.Recycled, pair{n.VM, n.Root, destroyed, deleted, true})
	}
	for _, kind := range []string{"Shared", "Borrowed", "Retained"} {
		e.Deletion.Preserved = append(e.Deletion.Preserved, baseline{kind, hash(kind), hash(kind)})
	}
	for i, f := range e.Negative {
		d := e.Deletion
		d.ClusterUID = f.ClusterUID
		d.Recycled = nil
		for _, role := range []string{"cp", "worker"} {
			d.Recycled = append(d.Recycled,
				pair{hash(f.Reason + "vm" + role), hash(f.Reason + "disk" + role), destroyed, deleted, true})
		}
		e.Negative[i].Deletion = d
	}
	slices.Sort(members)
	round := strings.Repeat("a", 32)
	marker := "capz-" + round
	e.Attempts = []cluster.ProbeEvidence{{ClusterUID: types.UID(uid), Version: cni.Version,
		Round: round, Result: cluster.ProbePassed,
		StartedAt: at(20), FinishedAt: at(25), Cleaned: true, Members: members,
		Client: e.Nodes[1].Member, Server: e.Nodes[2].Member,
		PodIP: marker, ClusterIP: marker, DNS: marker}}
	e.Before = observation{uid, cni.Version, at(18), members, "ProbeMissing", false}
	e.After = observation{uid, cni.Version, at(26), members, cluster.ProbePassed, true}
	e.Repeat = observation{uid, cni.Version, at(28), members, cluster.ProbePassed, true}
	return e
}

func manifestDigest() string {
	raw, err := os.ReadFile("../../../templates/addons/cni/calico.yaml")
	if err != nil {
		return ""
	}
	var catalog cni.Inventory
	lock, err := os.ReadFile("../../../templates/addons/cni/lock.json")
	if err != nil || json.Unmarshal(lock, &catalog) != nil || catalog.Kubernetes != cni.Version {
		return ""
	}
	hash := fmt.Sprintf("%x", sha256.Sum256(raw))
	if hash != catalog.Materials["calico.yaml"].SHA256 {
		return ""
	}
	return hash
}

var (
	digest  = regexp.MustCompile("^[0-9a-f]{64}$")
	release = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,47}$")
	roundID = regexp.MustCompile("^[0-9a-f]{32}$")
)

func hashes(values ...string) bool {
	for _, v := range values {
		if !digest.MatchString(v) {
			return false
		}
	}
	return true
}

func ordered(ts ...time.Time) bool {
	for i, t := range ts {
		if t.IsZero() || t.Location() != time.UTC || i > 0 && t.Before(ts[i-1]) {
			return false
		}
	}
	return true
}

func validImage(i image) bool {
	return release.MatchString(i.Version) && hashes(i.SHA256) && i.CompressedBytes > 0
}

func (e smoke) check(mode string) string {
	if e.Mode != mode || mode == live &&
		(e.ClusterUID == example().ClusterUID || e.Deletion.VerifiedAt.After(time.Now())) {
		return "invalid run origin"
	}
	if !validImage(e.Management) || !validImage(e.Node) || e.Management.SHA256 == e.Node.SHA256 ||
		!hashes(e.ManagementReportSHA256) || !e.EgressFenced || !e.ExternalBlocked || !e.CacheClean ||
		!e.ControlServicesReady || e.PublicPulls != 0 || e.ExternalDependencies != 0 || e.SSHInitializations != 0 {
		return "offline inputs"
	}
	if !e.delivery() {
		return "delivery, CNI or access"
	}
	members, workers := e.identities()
	if len(members) != 3 {
		return "node membership"
	}
	if !e.probes(members, workers) {
		return "probe sequence"
	}
	seen := map[string]bool{}
	if !e.Deletion.confirmed(e.ClusterUID, 3, seen) || !e.matchesInventory() {
		return "normal retirement"
	}
	if !e.failures(seen) {
		return "isolated failures or retirement"
	}
	return ""
}

func (e smoke) delivery() bool {
	a := e.Access
	return hashes(e.Namespace, e.ClusterUID, e.InfrastructureUID, e.Request, e.Endpoint,
		a.CA, a.DeliveredAudit, a.DeniedAudit) &&
		e.ClusterUID != e.InfrastructureUID && a.ClusterUID == e.ClusterUID && a.Endpoint == e.Endpoint &&
		a.DeliveredAudit != a.DeniedAudit && a.TargetTLS && a.WorkloadOnly && a.DeniedWithoutOutput &&
		e.Version == cni.Version && hashes(e.CNIManifest) && e.CNIManifest == manifestDigest() &&
		e.ReadyAtCNI >= 0 && e.ReadyAtCNI < 3 &&
		ordered(e.SubmittedAt, e.APIAt, e.CNIAt, e.Before.ObservedAt, e.FirstResponseAt,
			e.After.ObservedAt, e.Repeat.ObservedAt, e.Deletion.RequestedAt) &&
		e.After.ObservedAt.Before(e.Repeat.ObservedAt)
}

func (e smoke) identities() ([]string, []string) {
	members := make([]string, 0, 3)
	workers := make([]string, 0, 2)
	seen := map[string]bool{}
	ready := 0
	for _, n := range e.Nodes {
		if !n.Running || !n.Ready || !n.Verified || !n.NoCloudTaint || n.Node != n.NodeRef ||
			!ordered(e.SubmittedAt, n.ReadyAt, e.Before.ObservedAt) {
			return nil, nil
		}
		if !n.ReadyAt.After(e.CNIAt) {
			ready++
		}
		for _, id := range []string{n.Machine, n.VM, n.Root, n.ProviderID, n.Node, n.Member} {
			if !hashes(id) || seen[id] {
				return nil, nil
			}
			seen[id] = true
		}
		members = append(members, n.Member)
		if !n.ControlPlane {
			workers = append(workers, n.Member)
		}
	}
	if len(workers) != 2 || ready != e.ReadyAtCNI {
		return nil, nil
	}
	slices.Sort(members)
	return members, workers
}

func (e smoke) probes(members, workers []string) bool {
	if !e.NeverPull || !e.OrdinaryPods || !e.NoExternalCCM || e.QueryProbeWrites != 0 || len(e.Attempts) == 0 ||
		e.MaxAgeSeconds <= 0 || e.MaxAgeSeconds > int((1<<63-1)/time.Second) {
		return false
	}
	for i, o := range []observation{e.Before, e.After, e.Repeat} {
		if o.ClusterUID != e.ClusterUID || o.Version != e.Version || !slices.Equal(o.Members, members) ||
			o.BusinessReady != (i > 0) || i == 0 && o.ProbeReason != "ProbeMissing" ||
			i > 0 && o.ProbeReason != cluster.ProbePassed {
			return false
		}
	}
	seen := map[string]bool{}
	end := e.Before.ObservedAt
	var first *cluster.ProbeEvidence
	for i := range e.Attempts {
		a := e.Attempts[i]
		if a.Result == cluster.ProbePassed && first == nil {
			first = &e.Attempts[i]
		}
		if i > 0 && !a.StartedAt.After(e.Attempts[i-1].StartedAt) {
			return false
		}
		if seen[a.Round] || !ordered(end, a.StartedAt, a.FinishedAt) || !e.attempt(a, members, workers) {
			return false
		}
		seen[a.Round] = true
		end = a.FinishedAt
	}
	last := e.Attempts[len(e.Attempts)-1]
	return last.Result == cluster.ProbePassed && first != nil &&
		ordered(first.StartedAt, e.FirstResponseAt, first.FinishedAt, end, e.After.ObservedAt) &&
		e.Repeat.ObservedAt.Sub(end) <= time.Duration(e.MaxAgeSeconds)*time.Second
}

func (e smoke) attempt(a cluster.ProbeEvidence, members, workers []string) bool {
	if string(a.ClusterUID) != e.ClusterUID || a.Version != e.Version || !roundID.MatchString(a.Round) ||
		!a.Cleaned || !slices.Equal(a.Members, members) || !slices.Contains(workers, a.Client) ||
		!slices.Contains(workers, a.Server) || a.Client == a.Server {
		return false
	}
	for _, v := range []string{a.PodIP, a.ClusterIP, a.DNS} {
		if v != "capz-"+a.Round && (a.Result == cluster.ProbePassed ||
			(v != "" && v != "Unavailable" && v != "Mismatch")) {
			return false
		}
	}
	return a.Result == cluster.ProbePassed || a.Result == cluster.ProbeMismatch || a.Result == cluster.ProbeChanged
}

func (e smoke) matchesInventory() bool {
	for _, n := range e.Nodes {
		if !slices.ContainsFunc(e.Deletion.Recycled, func(p pair) bool { return p.VM == n.VM && p.Root == n.Root }) {
			return false
		}
	}
	return true
}

func (d deletion) confirmed(uid string, count int, seen map[string]bool) bool {
	if d.ClusterUID != uid || d.Policy != "Delay" || !d.Authorized || !d.ClusterGone || !d.NoExpunge || !d.ProbeGone ||
		d.Unexplained != 0 || !ordered(d.RequestedAt, d.VerifiedAt) || len(d.Recycled) != count || len(d.Preserved) != 3 {
		return false
	}
	for _, p := range d.Recycled {
		if !hashes(p.VM, p.Root) || p.VM == p.Root || seen[p.VM] || seen[p.Root] || !p.OwnershipVerified ||
			p.VMState != destroyed || p.RootState != deleted {
			return false
		}
		seen[p.VM], seen[p.Root] = true, true
	}
	for _, kind := range []string{"Shared", "Borrowed", "Retained"} {
		if !slices.ContainsFunc(d.Preserved, func(b baseline) bool {
			return b.Kind == kind && b.Before == b.After && hashes(b.Before)
		}) {
			return false
		}
	}
	return true
}

func (e smoke) failures(seen map[string]bool) bool {
	if len(e.Negative) != 2 {
		return false
	}
	want := map[string][2]string{identity: {"Identity", "VerifyIdentity"}, scheduling: {"Scheduling", "ReplaceNode"}}
	used := map[string]bool{e.ClusterUID: true, e.Namespace: true}
	for _, f := range e.Negative {
		expected, ok := want[f.Reason]
		if f.Deletion.VerifiedAt.After(time.Now()) || !ok || expected != [2]string{f.Stage, f.Recovery} ||
			!f.Isolated || !f.Injected || f.BusinessReady || !f.Cleaned ||
			!f.Deletion.confirmed(f.ClusterUID, 2, seen) {
			return false
		}
		for _, v := range []string{f.Namespace, f.ClusterUID, f.Object, f.Inventory} {
			if !hashes(v) || used[v] {
				return false
			}
			used[v] = true
		}
		delete(want, f.Reason)
	}
	return true
}

type management struct {
	Artifact        string          `json:"artifact"`
	Boots           map[string]boot `json:"boots"`
	CloneIsolated   bool            `json:"cloneIsolated"`
	CompressedBytes int64           `json:"compressedBytes"`
	IdentityStable  bool            `json:"identityStable"`
	ImportSeconds   float64         `json:"importSeconds"`
	MarkerIsolated  bool            `json:"markerAndConnectionIsolated"`
	Memory          int             `json:"memoryMiB"`
	Platform        string          `json:"platform"`
	Recovery        string          `json:"recovery"`
	SHA256          string          `json:"sha256"`
	VCPU            int             `json:"vcpu"`
	VirtualBytes    int64           `json:"virtualBytes"`
}

type boot struct {
	Clusters     int            `json:"clusterCount"`
	Disk         int64          `json:"diskUsedKiB"`
	Audited      bool           `json:"egressAudited"`
	Fenced       bool           `json:"fencedBeforeBoot"`
	Internal     bool           `json:"internalReady"`
	NoV4         bool           `json:"noIPv4Route"`
	NoV6         bool           `json:"noIPv6Route"`
	Cores        float64        `json:"peakCores"`
	RSS          int64          `json:"peakRSSKiB"`
	Dependencies int            `json:"publicDependencies"`
	Pulls        int            `json:"publicPulls"`
	Ready        bool           `json:"ready"`
	Empty        bool           `json:"registrationAbsent"`
	Duration     float64        `json:"sampleSeconds"`
	Samples      int            `json:"samples"`
	Up           map[string]int `json:"upSeconds"`
}

var stages = strings.Fields("admission api bootstrap cert-manager certificate clock control-plane core dns " +
	"finalInventory images infrastructure inventory ready start storage")

func (b boot) valid() bool {
	if !b.Audited || !b.Fenced || !b.Internal || !b.NoV4 || !b.NoV6 || !b.Empty || !b.Ready ||
		b.Clusters != 0 || b.Dependencies != 0 || b.Pulls != 0 || b.Samples <= 0 || b.Duration <= 0 ||
		b.Cores <= 0 || b.RSS <= 0 || b.Disk <= 0 || len(b.Up) != len(stages) {
		return false
	}
	for _, stage := range stages {
		if n, ok := b.Up[stage]; !ok || n < 0 || n > b.Up["ready"] {
			return false
		}
	}
	return true
}

func (e smoke) managementReport(data []byte) bool {
	var m management
	if fmt.Sprintf("%x", sha256.Sum256(data)) != e.ManagementReportSHA256 || !decode(data, &m) ||
		e.Management != (image{m.Artifact, m.SHA256, m.CompressedBytes}) ||
		!m.CloneIsolated || !m.IdentityStable || !m.MarkerIsolated || len(m.Boots) != 3 ||
		m.VCPU <= 0 || m.Memory <= 0 || m.ImportSeconds <= 0 || m.VirtualBytes <= 0 ||
		!regexp.MustCompile(`^[0-9]+(\.[0-9]+){3}$`).MatchString(m.Platform) || m.Recovery != "retained" {
		return false
	}
	return m.Boots["first"].valid() && m.Boots["reboot"].valid() && m.Boots["clone"].valid()
}

// Require explicit false and zero fields too. Compare the parsed JSON trees,
// not the textual encoding, to allow whitespace and key order differences.
func decode(data []byte, out any) bool {
	if problems, err := strict.UnmarshalStrict(data, out); err != nil || len(problems) > 0 {
		return false
	}
	encoded, err := json.Marshal(out)
	var a, b any
	return err == nil && json.Unmarshal(data, &a) == nil && json.Unmarshal(encoded, &b) == nil &&
		complete(a, b)
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal("evidence unavailable")
	}
	defer func() { _ = f.Close() }()
	const maxSize = 1 << 20
	b, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil || len(b) > maxSize {
		t.Fatal("evidence unreadable or oversized")
	}
	return b
}

func TestCloudEvidence(t *testing.T) {
	path, mgmt := os.Getenv("CAPZ_CLOUD_SMOKE"), os.Getenv("CAPZ_MANAGEMENT_EVIDENCE")
	if path == "" && mgmt == "" {
		t.Skip("requires authorized Cloud records")
	}
	var e smoke
	if !decode(read(t, path), &e) {
		t.Fatal("invalid Cloud evidence schema")
	}
	if reason := e.check(live); reason != "" {
		t.Fatal(reason)
	}
	if !e.managementReport(read(t, mgmt)) {
		t.Fatal("management evidence mismatch")
	}
	t.Logf("first verified three-path response within %v of submission", e.FirstResponseAt.Sub(e.SubmittedAt))
}

func TestCloudPreparation(t *testing.T) {
	raw, err := json.Marshal(example())
	var e smoke
	if err != nil || !decode(raw, &e) {
		t.Fatal("fixture failed schema check")
	}
	if reason := e.check(synthetic); reason != "" {
		t.Fatal(reason)
	}
	if os.Getenv("CAPZ_SMOKE_EXAMPLE") == "1" {
		fmt.Printf("EXAMPLE %s\n", raw)
	}
	if e.check(live) == "" {
		t.Fatal("synthetic accepted")
	}
	e.Mode = live
	if e.check(live) == "" {
		t.Fatal("relabeled synthetic accepted")
	}
}

// Strict decoding checked the scalar types already. Compare the shape so UTC
// timestamps can have trailing fractional zeros without permitting missing keys.
func complete(input, expected any) bool {
	switch want := expected.(type) {
	case map[string]any:
		got, ok := input.(map[string]any)
		if !ok || len(got) != len(want) {
			return false
		}
		for k, v := range want {
			if !complete(got[k], v) {
				return false
			}
		}
	case []any:
		got, ok := input.([]any)
		if !ok || len(got) != len(want) {
			return false
		}
		for i, v := range want {
			if !complete(got[i], v) {
				return false
			}
		}
	}
	return input != nil && expected != nil
}

func TestStrictRecords(t *testing.T) {
	b, err := json.Marshal(example())
	if err != nil {
		t.Fatal("fixture encoding")
	}
	for _, change := range []string{"", `"Extra":0,`, `"publicPulls":0,`, `"PublicPulls":null,`,
		`"PublicPulls":0,"PublicPulls":0,`} {
		bad := strings.Replace(string(b), `"PublicPulls":0,`, change, 1)
		if decode([]byte(bad), &smoke{}) {
			t.Error("accepted incomplete or unexpected fields")
		}
	}
}

func TestRejectedRuns(t *testing.T) {
	for name, change := range map[string]func(*smoke){
		"public pulls":       func(e *smoke) { e.PublicPulls++ },
		"ssh":                func(e *smoke) { e.SSHInitializations++ },
		"manifest":           func(e *smoke) { e.CNIManifest = e.Endpoint },
		"late CNI":           func(e *smoke) { e.CNIAt = e.Before.ObservedAt },
		"credential leakage": func(e *smoke) { e.Access.DeniedWithoutOutput = false },
		"issuer":             func(e *smoke) { e.Access.ClusterUID = e.InfrastructureUID },
		"raw ID":             func(e *smoke) { e.Nodes[0].VM = "raw" },
		"lost owner":         func(e *smoke) { e.Nodes[1].Verified = false },
		"node ref":           func(e *smoke) { e.Nodes[1].NodeRef = e.Nodes[0].Node },
		"duplicate identity": func(e *smoke) { e.Nodes[1].ProviderID = e.Nodes[0].ProviderID },
		"taint":              func(e *smoke) { e.Nodes[2].NoCloudTaint = false },
		"wrong role":         func(e *smoke) { e.Nodes[2].ControlPlane = true },
		"control plane pod":  func(e *smoke) { e.Attempts[0].Client = e.Nodes[0].Member },
		"same host":          func(e *smoke) { e.Attempts[0].Server = e.Attempts[0].Client },
		"DNS":                func(e *smoke) { e.Attempts[0].DNS = "" },
		"early":              func(e *smoke) { e.Before.BusinessReady = true },
		"stale":              func(e *smoke) { e.MaxAgeSeconds = 1 },
		"query wrote":        func(e *smoke) { e.QueryProbeWrites++ },
		"replay":             func(e *smoke) { e.Repeat.ClusterUID = e.InfrastructureUID },
		"node replaced":      func(e *smoke) { e.Nodes[2].Member = e.InfrastructureUID },
		"failed latest": func(e *smoke) {
			a := e.Attempts[0]
			a.StartedAt, a.FinishedAt = a.FinishedAt, e.After.ObservedAt
			a.Round, a.Result = strings.Repeat("b", 32), cluster.ProbeMismatch
			a.PodIP, a.ClusterIP, a.DNS = "", "", ""
			e.Attempts = append(e.Attempts, a)
			e.FirstResponseAt = e.Attempts[0].StartedAt
		},
		"shared fault":     func(e *smoke) { e.Negative[0].Namespace = e.Namespace },
		"false ready":      func(e *smoke) { e.Negative[1].BusinessReady = true },
		"missing recovery": func(e *smoke) { e.Negative[0].Recovery = "" },
		"wrong diagnosis":  func(e *smoke) { e.Negative[0].Reason = scheduling },
		"reused disk":      func(e *smoke) { e.Negative[1].Deletion.Recycled[1].Root = e.Nodes[1].Root },
		"not cleaned":      func(e *smoke) { e.Negative[0].Deletion.Unexplained++ },
		"new UID":          func(e *smoke) { e.Deletion.ClusterUID = e.InfrastructureUID },
		"not owned":        func(e *smoke) { e.Deletion.Recycled[1].OwnershipVerified = false },
		"single 404":       func(e *smoke) { e.Deletion.Recycled[1].VMState = "Missing" },
		"root mismatch":    func(e *smoke) { e.Deletion.Recycled[2].Root = e.Namespace },
		"expunge":          func(e *smoke) { e.Deletion.NoExpunge = false },
		"shared changed":   func(e *smoke) { e.Deletion.Preserved[0].After = e.Request },
	} {
		e := example()
		change(&e)
		if e.check(synthetic) == "" {
			t.Errorf("accepted %s", name)
		}
	}
}

func TestManagementReport(t *testing.T) {
	e := example()
	b := boot{0, 1, true, true, true, true, true, 1, 1, 0, 0, true, true, 2, 2, map[string]int{}}
	for _, k := range stages {
		b.Up[k] = 1
	}
	m := management{e.Management.Version, map[string]boot{"first": b, "clone": b, "reboot": b}, true,
		e.Management.CompressedBytes, true, 1, true, 128, "1.2.3.4", "retained", e.Management.SHA256, 1, 1024}
	for i := range 3 {
		if i == 1 {
			b.Empty = false
			m.Boots["clone"] = b
		}
		if i == 2 {
			b.Empty = true
			m.Boots["clone"] = b
			m.SHA256 = e.Node.SHA256
		}
		data, err := json.Marshal(m)
		e.ManagementReportSHA256 = fmt.Sprintf("%x", sha256.Sum256(data))
		if err != nil || e.managementReport(data) != (i == 0) {
			t.Error("management provenance or isolation")
		}
	}
}
