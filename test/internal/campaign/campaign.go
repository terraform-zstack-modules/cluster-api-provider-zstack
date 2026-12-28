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

// Package campaign links independently retained air-gap evidence to a single
// platform in a signed-off release. No acceptance input can launch a command.
package campaign

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	strict "sigs.k8s.io/json"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/templates/addons/cni"
)

const (
	cloud      = "cloud"
	virt       = "zsvirt"
	passed     = "Passed"
	edgeMode   = "EdgeKVM"
	prefix     = "sha256:"
	planFile   = "plan.json"
	indexFile  = "index.json"
	reportFile = "replay.json"
)

var (
	hashText = regexp.MustCompile("^[a-f0-9]{64}$")
	compact  = regexp.MustCompile("^[a-f0-9]{32}$")
	guid     = regexp.MustCompile("^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$")
)

func valid(x string, pattern *regexp.Regexp) bool {
	return pattern.MatchString(x) && strings.Trim(x, "0-") != ""
}
func hash(x string) bool { return valid(x, hashText) }
func qualified(x string) bool {
	return strings.HasPrefix(x, prefix) && hash(strings.TrimPrefix(x, prefix))
}
func sha(raw []byte) string { return fmt.Sprintf("%x", sha256.Sum256(raw)) }
func strictJSON(raw []byte, dst any) bool {
	violations, err := strict.UnmarshalStrict(raw, dst)
	return len(violations) == 0 && err == nil
}

type seal struct {
	CandidateSHA256, Platform, ServerVersion, SDK, Template, Manager, Node, ImageID string
	ConnectionID, Namespace, Project, NetworkID, AccountUUID, NetworkType, Channel  string
}

const readyState = "Ready"
const liveSchema = "capz-airgap/v1"
const cancelKey = "cancel"

type enrollment struct {
	Schema                  string
	Target                  seal
	Preload, CNI            string
	Networks                []string
	ManagerBytes, NodeBytes int64
	SecurityManagement      string
	Listener                listener
}
type replay struct {
	Files map[string]string
	Tests map[string]string
	Count int
	Head  string
}
type files map[string][]byte

func (f files) take(dir, path, pin string) bool {
	if !hash(pin) || !filepath.IsLocal(path) || filepath.Clean(path) != path {
		return false
	}
	name := dir
	for piece := range strings.SplitSeq(path, "/") {
		name = filepath.Join(name, piece)
		info, err := os.Lstat(name)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0077 != 0 {
			return false
		}
	}
	info, err := os.Stat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 16<<20 {
		return false
	}
	raw, err := os.ReadFile(name)
	if err != nil || sha(raw) != pin {
		return false
	}
	f[path] = raw
	return true
}
func (f files) load(dir, pin string, r *replay) bool {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 || !f.take(dir, reportFile, pin) ||
		!strictJSON(f[reportFile], r) || r.Count < 3 || r.Count > 128 || len(r.Files) > 1024 || !hash(r.Head) {
		return false
	}
	names, err := os.ReadDir(filepath.Join(dir, "rounds"))
	if err != nil || len(names) != r.Count {
		return false
	}
	for k, v := range r.Files {
		if k == reportFile || !f.take(dir, k, v) {
			return false
		}
	}
	return true
}

// Summary omits tenant and machine identities. It is scoped to a single platform.
type Summary struct {
	// These links are deliberately excluded from exported reports.
	// Compatibility is checked in memory from both approved archives.
	receipts                                             [4]string
	unique                                               map[string]bool
	Platform, CandidateSHA256, Head                      string
	Attempts, Consecutive                                int
	ServerVersion, SDK, NetworkType, Channel, Kubernetes string
	Manager, Node, Template                              string
	ManagerBytes, NodeBytes                              int64
	Rounds                                               []Metrics
}

// Verify requires the pre-run enrollment and final independent replay pins
// from outside the archive. No prefix of a sealed history may be discarded.
func Verify(dir, platform, planPin, replayPin string) (Summary, error) {
	f := files{}
	var p enrollment
	var r replay
	if !f.load(dir, replayPin, &r) || !hash(planPin) || sha(f[planFile]) != planPin ||
		!strictJSON(f[planFile], &p) || p.Target.Platform != platform || p.Schema != liveSchema {
		return Summary{}, fmt.Errorf("untrusted campaign archive")
	}
	return verify(f, p, r, planPin)
}

func verify(f files, p enrollment, r replay, planPin string) (Summary, error) {
	seq := history{seen: map[string]bool{}, previous: planPin}
	if !p.matches(f) || !p.specials(f, r.Tests) || !p.cutover(f) || !diagnostics(f["diagnostics.json"], p.Target, &seq) {
		return Summary{}, fmt.Errorf("candidate, endpoint, diagnostic or specialist evidence mismatch")
	}
	if !seq.fresh(p.Listener.Target, p.Listener.Client, p.Listener.Old, p.Listener.New, p.SecurityManagement) {
		return Summary{}, fmt.Errorf("reused platform source")
	}
	for i := 1; i <= r.Count; i++ {
		if !seq.add(f, r.Tests, i, p) {
			return Summary{}, fmt.Errorf("invalid attempt %d", i)
		}
	}
	if seq.previous != r.Head || seq.streak < 3 {
		return Summary{}, fmt.Errorf("unsealed or insufficient consecutive successes")
	}
	s := p.Target
	return Summary{
		receipts: [4]string{r.Tests["submission"], r.Tests[cancelKey], r.Tests["security"], r.Tests["fleet"]},
		unique:   seq.seen,
		Platform: s.Platform, CandidateSHA256: s.CandidateSHA256, Head: r.Head, Attempts: r.Count, Consecutive: seq.streak,
		ServerVersion: s.ServerVersion, SDK: s.SDK, NetworkType: s.NetworkType, Channel: s.Channel, Kubernetes: cni.Version,
		Manager: s.Manager, Node: s.Node, Template: s.Template, ManagerBytes: p.ManagerBytes, NodeBytes: p.NodeBytes, Rounds: seq.metrics,
	}, nil
}

type source struct {
	Platform, ServerVersion, ConnectionID, Namespace, Project string
	Management                                                struct{ Mode, SourceDigest, SiteEvidenceDigest string }
	Node                                                      struct {
		ImageID, SourceDigest, State string
		Visible                      bool
	}
}
type candidate struct {
	Version        string
	Plugins        map[string]string
	SDK, Templates map[string]string
	Management     struct{ FileDigest, BundleDigest string }
	Node           struct{ FileDigest, Kubernetes string }
	Imports        map[string]source
}

type edge struct {
	Platform, ConnectionID, Project, ServerVersion, Mode, SourceDigest, BundleDigest, State string
	BootID, NamespaceUID, CaptureDigest                                                     string
}

func edgeFile(platform string) string { return "edge-" + platform + ".json" }
func (p enrollment) matches(f files) bool {
	s := p.Target
	var i candidate
	if !hash(s.CandidateSHA256) || sha(f[indexFile]) != s.CandidateSHA256 || json.Unmarshal(f[indexFile], &i) != nil ||
		i.Version != "v0.2.0" || !slices.Contains([]string{cloud, virt}, s.Platform) {
		return false
	}
	module, version := "github.com/zstackio/zstack-sdk-go-v2", "v0.0.10"
	if s.Platform == virt {
		module, version = "github.com/terraform-zstack-modules/zsphere-sdk-go", "v1.2.0"
	}
	x := i.Imports[s.Platform]
	if s.SDK != version || i.SDK[module] != version || x.Platform != s.Platform || x.ServerVersion != s.ServerVersion ||
		x.ConnectionID != s.ConnectionID || x.Project != s.Project || x.Namespace != s.Namespace ||
		s.NetworkType != "L3BasicNetwork" || s.Channel != "UserData" ||
		!valid(s.NetworkID, compact) || !valid(s.AccountUUID, compact) {
		return false
	}
	return p.artifacts(f, i, x)
}
func (p enrollment) artifacts(f files, i candidate, x source) bool {
	s := p.Target
	return i.Node.Kubernetes == cni.Version && qualified(p.CNI) && p.CNI == i.Plugins["calico.yaml"] &&
		qualified(s.Template) && s.Template == i.Templates[s.Platform] && p.ManagerBytes > 0 && p.NodeBytes > 0 &&
		qualified(s.Manager) && s.Manager == x.Management.SourceDigest && s.Manager == i.Management.FileDigest &&
		qualified(s.Node) && s.Node == x.Node.SourceDigest && s.Node == i.Node.FileDigest && s.Manager != s.Node &&
		valid(s.ImageID, compact) && s.ImageID == x.Node.ImageID && x.Node.State == readyState && x.Node.Visible &&
		x.Management.Mode == edgeMode && qualified(x.Management.SiteEvidenceDigest) &&
		x.Management.SiteEvidenceDigest == prefix+sha(f[edgeFile(s.Platform)])
}

func (p enrollment) specials(f files, tests map[string]string) bool {
	s := p.Target
	if !f.specialties(tests) {
		return false
	}
	var i candidate
	var e edge
	var fleet struct {
		Site struct {
			CandidateDigest string
			Edge            edge
			ScopeA          struct {
				Namespace, ConnectionID, Project, AccountUUID, NetworkID string
			}
		}
	}
	if json.Unmarshal(f[indexFile], &i) != nil || json.Unmarshal(f[edgeFile(s.Platform)], &e) != nil ||
		json.Unmarshal(f["fleet/"+s.Platform+".target.json"], &fleet) != nil {
		return false
	}
	a := fleet.Site.ScopeA
	if fleet.Site.CandidateDigest != prefix+s.CandidateSHA256 || e != fleet.Site.Edge ||
		e.Platform != s.Platform || e.ServerVersion != s.ServerVersion || e.BundleDigest != i.Management.BundleDigest ||
		e.Mode != edgeMode || e.State != readyState || e.ConnectionID != s.ConnectionID || e.Project != s.Project ||
		e.SourceDigest != s.Manager || !valid(e.NamespaceUID, guid) || !valid(e.BootID, guid) || e.NamespaceUID == e.BootID ||
		!qualified(e.CaptureDigest) || a.Project != s.Project || a.ConnectionID != s.ConnectionID ||
		a.Namespace != s.Namespace || a.AccountUUID != s.AccountUUID || a.NetworkID != s.NetworkID {
		return false
	}
	return p.security(f) && s.faults(f, e.NamespaceUID)
}
func (p enrollment) security(f files) bool {
	var pins []struct{ Platform, Candidate, Management string }
	if json.Unmarshal(f["security.target.json"], &pins) != nil || len(pins) != 2 || !hash(p.SecurityManagement) {
		return false
	}
	for _, x := range pins {
		if x.Platform == p.Target.Platform {
			return x.Candidate == p.Target.CandidateSHA256 && x.Management == p.SecurityManagement
		}
	}
	return false
}
func (s seal) faults(f files, management string) bool {
	for _, k := range []string{"submission", cancelKey} {
		var t struct {
			CandidateSHA256 string
			Targets         []struct {
				Environment struct {
					Scope                                     struct{ Platform, Namespace, ConnectionID, Project string }
					AccountUUID, ServerVersion, ManagementUID string
				}
			}
		}
		if json.Unmarshal(f[k+".target.json"], &t) != nil || len(t.Targets) != 2 || t.CandidateSHA256 != s.CandidateSHA256 {
			return false
		}
		n := 0
		if s.Platform == virt {
			n = 1
		}
		e := t.Targets[n].Environment
		if e.Scope.Platform != s.Platform || e.Scope.Project != s.Project || e.Scope.ConnectionID != s.ConnectionID ||
			e.Scope.Namespace != s.Namespace || e.AccountUUID != s.AccountUUID || e.ManagementUID != management || e.ServerVersion != s.ServerVersion {
			return false
		}
	}
	return true
}

func times(ts ...time.Time) bool {
	var prev time.Time
	for _, t := range ts {
		_, offset := t.Zone()
		if !t.After(prev) || offset != 0 || t.After(time.Now()) {
			return false
		}
		prev = t
	}
	return true
}

// Compatible checks two independently verified reports in Cloud, ZSvirt order.
// The release and dual-platform specialist inputs must match exactly, while
// per-attempt identities, observations and listener clients must be disjoint.
func Compatible(a, b Summary) bool {
	if a.Platform != cloud || b.Platform != virt || len(a.unique) == 0 || len(b.unique) == 0 ||
		a.receipts != b.receipts || a.CandidateSHA256 != b.CandidateSHA256 || a.Head == b.Head ||
		a.Manager != b.Manager || a.Node != b.Node || a.Kubernetes != b.Kubernetes ||
		a.ManagerBytes != b.ManagerBytes || a.NodeBytes != b.NodeBytes {
		return false
	}
	for key := range a.unique {
		if b.unique[key] {
			return false
		}
	}
	return true
}
