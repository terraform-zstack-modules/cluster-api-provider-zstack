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

package matrix

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	strict "sigs.k8s.io/json"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/campaign"
)

const (
	rejected  = "Rejected"
	external  = "external-tcp-6443"
	network   = "L3BasicNetwork"
	cloud     = "cloud"
	virt      = "zsvirt"
	supported = "Supported"
	unknown   = "Unverified"
	excluded  = "Unsupported"
)

type combination struct {
	Platform, ServerVersion, SDK, Network, Endpoint, Manager, Node, Template string
}

type entry struct {
	Combination              combination
	Status                   string
	PlanSHA256, ReplaySHA256 string
}

type manifest struct {
	CandidateSHA256 string
	Entries         []entry
	Options         []combination
}

type decision struct {
	Platform string
	Status   string
	Head     string
}

type release struct {
	Version          string
	Imports          map[string]struct{ Platform, ServerVersion string }
	SDK, Templates   map[string]string
	Management, Node struct{ FileDigest string }
}

func fingerprint(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func validDigest(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size && strings.Trim(s, "0") != "" && s == strings.ToLower(s)
}

func (r release) matches(c combination) bool {
	source := r.Imports[c.Platform]
	sdk := map[string]string{
		cloud: "github.com/zstackio/zstack-sdk-go-v2",
		virt:  "github.com/terraform-zstack-modules/zsphere-sdk-go",
	}
	if r.Version != "v0.2.0" || c.ServerVersion == "" || c.SDK == "" || source.Platform != c.Platform ||
		source.ServerVersion != c.ServerVersion || r.SDK[sdk[c.Platform]] != c.SDK ||
		c.Manager != r.Management.FileDigest || c.Node != r.Node.FileDigest || c.Manager == c.Node ||
		c.Template != r.Templates[c.Platform] || c.Network != network || c.Endpoint != external {
		return false
	}
	for _, v := range []string{c.Node, c.Manager, c.Template} {
		s, ok := strings.CutPrefix(v, "sha256:")
		if !ok || !validDigest(s) {
			return false
		}
	}
	return true
}

func assess(e entry, candidate string, s *campaign.Summary) decision {
	c := e.Combination
	d := decision{Platform: c.Platform, Status: rejected}
	if e.Status != supported {
		if slices.Contains([]string{unknown, excluded, "Failed", "Blocked"}, e.Status) &&
			e.PlanSHA256 == "" && e.ReplaySHA256 == "" && s == nil {
			d.Status = e.Status
		}
		return d
	}
	if s == nil || s.CandidateSHA256 != candidate || s.Channel != "UserData" ||
		!validDigest(e.PlanSHA256) || !validDigest(e.ReplaySHA256) {
		return d
	}
	got := combination{s.Platform, s.ServerVersion, s.SDK, s.NetworkType, external, s.Manager, s.Node, s.Template}
	if got == c {
		d.Status = supported
		d.Head = s.Head
	}
	return d
}

func evaluate(m manifest, r release, evidence [2]*campaign.Summary) ([]decision, bool) {
	if len(m.Entries) != 2 || m.Entries[0].Combination.Platform != cloud || m.Entries[1].Combination.Platform != virt ||
		m.Options == nil || !validDigest(m.CandidateSHA256) {
		return nil, false
	}
	var rows []decision
	var allowed []combination
	valid := true
	for i, e := range m.Entries {
		d := assess(e, m.CandidateSHA256, evidence[i])
		if !r.matches(e.Combination) {
			d.Status = rejected
		}
		rows = append(rows, d)
		if d.Status != e.Status || d.Status == rejected {
			valid = false
		}
		if d.Status == supported {
			allowed = append(allowed, e.Combination)
		}
	}
	if len(allowed) == 2 && !campaign.Compatible(*evidence[0], *evidence[1]) {
		valid = false
	}
	return rows, valid && slices.Equal(allowed, m.Options)
}

func read(t *testing.T, path, pin string) []byte {
	t.Helper()
	f, err := os.Lstat(path)
	if err != nil || !f.Mode().IsRegular() || f.Mode().Perm()&0077 != 0 || f.Size() > 1<<20 {
		t.Fatal("private matrix input required")
	}
	raw, err := os.ReadFile(path)
	if err != nil || fingerprint(raw) != pin {
		t.Fatal("unapproved matrix input")
	}
	return raw
}

func TestReleaseMatrix(t *testing.T) { checkRelease(t, false) }

func TestDualPlatformRelease(t *testing.T) { checkRelease(t, true) }

func checkRelease(t *testing.T, dual bool) {
	t.Helper()
	var invalid [2]bool
	const prefix = "CAPZ_MATRIX_"
	var values [6]string
	anyInput := false
	for i, name := range []string{"MANIFEST", "SHA256", "INDEX", "INDEX_SHA256", "CLOUD", "ZSVIRT"} {
		v, ok := os.LookupEnv(prefix + name)
		anyInput = anyInput || ok
		if ok && v == "" {
			if i < 4 {
				t.Fatal("empty input")
			}
			invalid[i-4] = true
		}
		values[i] = v
	}
	if !anyInput {
		t.Skip("requires approved matrix and candidate")
	}
	var m manifest
	var r release
	issues, err := strict.UnmarshalStrict(read(t, values[0], values[1]), &m)
	if len(issues) > 0 || err != nil || m.CandidateSHA256 != values[3] || len(m.Entries) != 2 ||
		json.Unmarshal(read(t, values[2], values[3]), &r) != nil {
		t.Fatal("invalid release binding")
	}
	var evidence [2]*campaign.Summary
	for i, e := range m.Entries {
		if values[4+i] == "" {
			continue
		}
		s, err := campaign.Verify(values[4+i], []string{cloud, virt}[i], e.PlanSHA256, e.ReplaySHA256)
		if err != nil {
			invalid[i] = true
			continue
		}
		evidence[i] = &s
	}
	rows, ok := evaluate(m, r, evidence)
	for i := range rows {
		if invalid[i] {
			rows[i].Status = rejected
			ok = false
		}
	}
	t.Logf("campaign decisions %v", rows)
	if !ok {
		t.Fatal("matrix or delivery options not approved")
	}
	if dual && len(m.Options) != 2 {
		t.Fatal("both platforms must be supported")
	}
}

func TestOptionBoundaries(t *testing.T) {
	h := func(s string) string { return fingerprint([]byte(s)) }
	artifact := func(s string) string { return "sha256:" + h(s) }
	a := combination{cloud, "server-a", "sdk-a", network, external, artifact("manager"), artifact("node"), artifact("a")}
	b := combination{virt, "server-b", "sdk-b", network, external, a.Manager, a.Node, artifact("b")}
	var r release
	r.Version = "v0.2.0"
	r.Management.FileDigest = a.Manager
	r.Node.FileDigest = a.Node
	r.Imports = map[string]struct{ Platform, ServerVersion string }{
		cloud: {cloud, a.ServerVersion}, virt: {virt, b.ServerVersion}}
	r.Templates = map[string]string{cloud: a.Template, virt: b.Template}
	r.SDK = map[string]string{"github.com/zstackio/zstack-sdk-go-v2": a.SDK,
		"github.com/terraform-zstack-modules/zsphere-sdk-go": b.SDK}
	for i, c := range []combination{a, b} {
		m := manifest{h("candidate"),
			[]entry{{Combination: a, Status: unknown}, {Combination: b, Status: unknown}}, []combination{c}}
		m.Entries[i] = entry{c, supported, h("plan"), h("replay")}
		var proof [2]*campaign.Summary
		proof[i] = &campaign.Summary{Platform: c.Platform, CandidateSHA256: m.CandidateSHA256,
			ServerVersion: c.ServerVersion, SDK: c.SDK, NetworkType: network, Channel: "UserData",
			Manager: c.Manager, Node: c.Node, Template: c.Template, Head: h("head")}
		for _, state := range []string{unknown, "Failed", "Blocked", excluded} {
			m.Entries[1-i].Status = state
			rows, ok := evaluate(m, r, proof)
			if !ok || rows[i].Status != supported || rows[1-i].Status != state {
				t.Fatal("lost independent result")
			}
		}
		m.Entries[1-i].Status = supported
		if rows, ok := evaluate(m, r, proof); ok || rows[i].Status != supported || rows[1-i].Status != rejected {
			t.Fatal("missing evidence must reject only the affected platform")
		}
		m.Entries[1-i].Status = unknown
		if _, ok := evaluate(m, r, [2]*campaign.Summary{}); ok {
			t.Fatal("missing proof accepted")
		}
		for _, option := range [][]combination{nil, {}, {a, b}, {c, c}, {m.Entries[1-i].Combination}} {
			other := m
			other.Options = option
			if _, ok := evaluate(other, r, proof); ok {
				t.Fatal("undeclared or missing option")
			}
		}
		for _, mutate := range []func(*combination){
			func(x *combination) { x.SDK = "wrong" },
			func(x *combination) { x.ServerVersion = "other" },
			func(x *combination) { x.Endpoint = "first-vm" },
			func(x *combination) { x.Network = "unknown" },
			func(x *combination) { x.Node = x.Manager },
			func(x *combination) { x.Template = artifact("other") },
		} {
			x := c
			mutate(&x)
			if r.matches(x) {
				t.Fatal("unapproved combination")
			}
		}
		proof[i].CandidateSHA256 = h("different")
		if _, ok := evaluate(m, r, proof); ok {
			t.Fatal("cross-candidate reuse")
		}
	}
}
