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

package zsvirt_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	strict "sigs.k8s.io/json"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/zsvirt"
)

// No tickets or provider responses in this record. Only an inert marker may be hashed.
type capture struct {
	Machine, VM, Job, QueriedVM, QueriedMachine, Image, Network string
	InstanceID, Rendered, CloudID, Nonce, RenderedNonce, SHA256 string
	Bytes                                                       int
	Protected, Isolated, Present, CloudInitDone                 bool
}

type intent struct{ Machine, VM, Job string }

const gatewayEntry = "Gateway"

type spec struct {
	CPUNum                   int
	MemorySize, RootDiskSize int64
}

type recovery struct {
	Machine, VM, Job, ObservedVM                          string
	OriginalControlPlaneVM, JoinedControlPlaneVM, NodeUID string
	FreshMaterial, Joined                                 bool
	IssuedAt, JoinedAt                                    time.Time
}

type rejection struct {
	Recovery                                                                      recovery
	Machine, VM, Job, ObservedVM, Stage, Action                                   string
	ExpiredAt, AttemptedAt                                                        time.Time
	NoJoin, NoIndependentCluster, OriginalClusterUnchanged, NoResubmit, Recovered bool
}

type target struct {
	Samples    []intent
	Restricted struct {
		Principal, Entrypoint string
		Spec                  spec
		Control, Denied       intent
	}
	ControlPlane, Expired, Truncated intent
	Replacement                      struct{ Expired, Truncated intent }
	Version, Network, Image          string
	Scope                            c.Scope
	Limit                            int
	Nonces                           []string
}

type submission struct {
	Principal, Machine, VM, Job, AuditedJob, CheckedVM, Result string
	Tagged                                                     *bool
	Image, Network                                             string
	Spec                                                       spec
}

type restriction struct {
	Entrypoint                  string
	Control, Denied             submission
	ControlRecycled, NoRootDisk bool
}

func (r restriction) verified(image, network string) bool {
	a, b := r.Control, r.Denied
	return (r.Entrypoint == "Native" || r.Entrypoint == gatewayEntry) &&
		id.MatchString(a.Principal) && a.Principal == b.Principal &&
		a.Tagged != nil && !*a.Tagged && b.Tagged != nil && *b.Tagged &&
		a.Image == image && b.Image == image && a.Network == network && b.Network == network &&
		a.Spec == b.Spec && a.Spec.CPUNum > 0 && a.Spec.MemorySize > 0 && a.Spec.RootDiskSize > 0 &&
		a.AuditedJob == a.Job && b.AuditedJob == b.Job && a.CheckedVM == a.VM && b.CheckedVM == b.VM &&
		a.Result == "Created" && b.Result == "UserDataTagDenied" && r.ControlRecycled && r.NoRootDisk
}

type evidence struct {
	ControlPlane                                                                intent
	Restricted                                                                  restriction
	Version                                                                     string
	Scope                                                                       c.Scope
	Network, Image                                                              string
	Limit                                                                       int
	Samples                                                                     []capture
	RestrictedDenied, RestrictedNoVM, NoAlternative, NoSensitiveOutput, Cleaned bool
	Expired, Truncated                                                          rejection
}

var id = regexp.MustCompile("^[0-9a-f]{32}$")

func marker(nonce string, size int) []byte {
	const template = "## template: jinja\n#cloud-config\nwrite_files:\n" +
		"  - path: /var/lib/capz-delivery-marker\n    permissions: '0600'\n" +
		"    content: '%s {{ v1.instance_id }}'\n#"
	body := fmt.Sprintf(template, nonce)
	if !id.MatchString(nonce) || size <= len(body) || size > 1<<20 {
		return nil
	}
	return []byte(body + strings.Repeat("x", size-len(body)-1) + "\n")
}

func (e evidence) verified(g capture) bool {
	raw := marker(g.Nonce, e.Limit)
	if len(g.SHA256) != 2*sha256.Size || !g.Present || g.RenderedNonce != g.Nonce {
		return false
	}
	var digest [sha256.Size]byte
	n, err := hex.Decode(digest[:], []byte(g.SHA256))
	if len(raw) == 0 || !g.CloudInitDone || err != nil || n != len(digest) {
		return false
	}
	b := c.Binding{Scope: e.Scope, ClusterUID: "delivery", MachineUID: g.Machine, VMUUID: g.VM}
	req := c.CreateRequest{Operation: c.Operation{Binding: b, ID: g.Job, Action: c.Create},
		NetworkID: e.Network, ImageID: e.Image, Bootstrap: c.NewBootstrap(raw)}
	current := b
	current.VMUUID = g.QueriedVM
	current.MachineUID = g.QueriedMachine
	v := c.Instance{Binding: current, Protected: g.Protected, State: c.Present}
	guest := zsvirt.GuestDelivery{Binding: b, NetworkID: g.Network, ImageID: g.Image, Isolated: g.Isolated,
		CloudID: g.CloudID, InstanceID: g.InstanceID, RenderedInstanceID: g.Rendered, Bytes: g.Bytes, Digest: digest}
	p, failure := zsvirt.VerifyUserData(req, []c.Instance{v}, guest)
	return failure == "" && p.Covers(e.Scope, e.Network, e.Image, e.Limit)
}

var nodeUID = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

func (r rejection) valid(stage, cp string) bool {
	v := r.Recovery
	return r.Stage == stage && r.Action == "InspectOriginalAndReplace" && r.NoJoin && r.NoIndependentCluster &&
		r.OriginalClusterUnchanged && r.NoResubmit && r.Recovered && r.ObservedVM == r.VM &&
		!r.AttemptedAt.IsZero() && v.FreshMaterial && v.Joined && v.ObservedVM == v.VM &&
		v.OriginalControlPlaneVM == cp && v.JoinedControlPlaneVM == cp &&
		nodeUID.MatchString(v.NodeUID) && v.NodeUID != "00000000-0000-0000-0000-000000000000" &&
		!v.IssuedAt.IsZero() && r.AttemptedAt.Before(v.IssuedAt) && v.IssuedAt.Before(v.JoinedAt)
}

func (e evidence) valid() bool {
	if strings.TrimSpace(e.Version) == "" || len(e.Samples) != 2 || !e.RestrictedDenied || !e.RestrictedNoVM ||
		!e.NoAlternative || !e.NoSensitiveOutput || !e.Cleaned || e.Samples[0].Nonce == e.Samples[1].Nonce {
		return false
	}
	if !e.Restricted.verified(e.Image, e.Network) || e.Expired.Recovery.NodeUID == e.Truncated.Recovery.NodeUID {
		return false
	}
	seen := map[string]bool{}
	fresh := func(machine, vm, job string) bool {
		for _, v := range []string{machine, vm, job} {
			if !id.MatchString(v) || seen[v] {
				return false
			}
			seen[v] = true
		}
		return true
	}
	if !fresh(e.ControlPlane.Machine, e.ControlPlane.VM, e.ControlPlane.Job) {
		return false
	}
	for _, s := range []submission{e.Restricted.Control, e.Restricted.Denied} {
		if !fresh(s.Machine, s.VM, s.Job) {
			return false
		}
	}
	for _, g := range e.Samples {
		if !fresh(g.Machine, g.VM, g.Job) || !e.verified(g) {
			return false
		}
	}
	for _, r := range []rejection{e.Expired, e.Truncated} {
		v := r.Recovery
		if !fresh(r.Machine, r.VM, r.Job) || !fresh(v.Machine, v.VM, v.Job) {
			return false
		}
	}
	return e.Expired.valid("JoinExpired", e.ControlPlane.VM) && !e.Expired.ExpiredAt.IsZero() &&
		e.Expired.ExpiredAt.Before(e.Expired.AttemptedAt) && e.Truncated.valid("UserDataTruncated", e.ControlPlane.VM)
}

var releaseVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(\.[0-9]+)?$`)

func (e evidence) matches(t target) bool {
	if len(t.Samples) != 2 || len(e.Samples) != 2 || e.ControlPlane != t.ControlPlane {
		return false
	}
	for i, g := range e.Samples {
		if t.Samples[i] != (intent{g.Machine, g.VM, g.Job}) {
			return false
		}
	}
	r, w := e.Restricted, t.Restricted
	match := func(s submission, expected intent) bool {
		return w.Principal == s.Principal && w.Spec == s.Spec && expected == (intent{s.Machine, s.VM, s.Job})
	}
	if w.Entrypoint != r.Entrypoint || !match(r.Control, w.Control) || !match(r.Denied, w.Denied) {
		return false
	}
	failure := func(r rejection, origin, replacement intent) bool {
		v := r.Recovery
		return origin == (intent{r.Machine, r.VM, r.Job}) && replacement == (intent{v.Machine, v.VM, v.Job})
	}
	return failure(e.Expired, t.Expired, t.Replacement.Expired) &&
		failure(e.Truncated, t.Truncated, t.Replacement.Truncated) &&
		releaseVersion.MatchString(t.Version) && t.Version == e.Version && t.Scope == e.Scope &&
		t.Network == e.Network && t.Image == e.Image && t.Limit == e.Limit && e.valid() &&
		len(t.Nonces) == 2 && t.Nonces[0] == e.Samples[0].Nonce && t.Nonces[1] == e.Samples[1].Nonce
}

func TestGuestEvidence(t *testing.T) {
	path, hasRecord := os.LookupEnv("CAPZ_ZSVIRT_DELIVERY")
	targetPath, hasTarget := os.LookupEnv("CAPZ_ZSVIRT_TARGET")
	if !hasRecord && !hasTarget {
		t.Skip("protected ZSvirt evidence required")
	}
	var expected target
	approval, err := os.ReadFile(targetPath)
	if err != nil {
		t.Fatal("independent ZSvirt target required")
	}
	if issues, err := strict.UnmarshalStrict(approval, &expected); err != nil || len(issues) != 0 {
		t.Fatal("invalid target")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("protected evidence unavailable")
	}
	var e evidence
	issues, err := strict.UnmarshalStrict(data, &e)
	if err != nil || len(issues) > 0 || !e.matches(expected) {
		t.Fatal("unverified ZSvirt delivery")
	}
}

func synthetic() evidence {
	uid := func(i int) string { return fmt.Sprintf("%032x", i) }
	e := evidence{Scope: c.Scope{Platform: c.ZSvirt, Namespace: "test", ConnectionID: "connection", Project: "team"},
		Version: "synthetic", Network: uid(100), Image: uid(101), Limit: 8192, RestrictedDenied: true, RestrictedNoVM: true,
		NoAlternative: true, NoSensitiveOutput: true, Cleaned: true}
	for i := 1; i < 3; i++ {
		vm, m, nonce := uid(i), uid(i+2), uid(i+4)
		e.Samples = append(e.Samples, capture{Machine: m, VM: vm, Job: uid(i + 6), QueriedVM: vm, QueriedMachine: m,
			Image: e.Image, Network: e.Network, InstanceID: vm, Rendered: vm, Nonce: nonce,
			RenderedNonce: nonce, Present: true, CloudID: "zstack",
			SHA256: fmt.Sprintf("%x", sha256.Sum256(marker(nonce, e.Limit))), Bytes: e.Limit,
			Protected: true, Isolated: true, CloudInitDone: true})
	}
	e.ControlPlane = intent{uid(70), uid(71), uid(72)}
	failed := func(i int, stage string) rejection {
		return rejection{Recovery: recovery{
			Machine: uid(i + 3), VM: uid(i + 4), Job: uid(i + 5), ObservedVM: uid(i + 4),
			OriginalControlPlaneVM: e.ControlPlane.VM, JoinedControlPlaneVM: e.ControlPlane.VM,
			NodeUID: fmt.Sprintf("12345678-0000-0000-0000-%012x", i), FreshMaterial: true, Joined: true,
			IssuedAt: time.Unix(40, 0), JoinedAt: time.Unix(50, 0),
		}, Machine: uid(i), VM: uid(i + 1), ObservedVM: uid(i + 1), Job: uid(i + 2), Stage: stage,
			Action: "InspectOriginalAndReplace", NoJoin: true, NoIndependentCluster: true, OriginalClusterUnchanged: true,
			NoResubmit: true, Recovered: true, AttemptedAt: time.Unix(30, 0)}
	}
	size := spec{2, 4 << 30, 24 << 30}
	e.Restricted = restriction{Entrypoint: gatewayEntry,
		Control: submission{uid(50), uid(51), uid(52), uid(53), uid(53), uid(52),
			"Created", new(false), e.Image, e.Network, size},
		Denied: submission{uid(50), uid(54), uid(55), uid(56), uid(56), uid(55),
			"UserDataTagDenied", new(true), e.Image, e.Network, size},
		ControlRecycled: true, NoRootDisk: true}
	e.Expired = failed(10, "JoinExpired")
	e.Expired.ExpiredAt = time.Unix(20, 0)
	e.Truncated = failed(20, "UserDataTruncated")
	return e
}

func TestCapture(t *testing.T) {
	if !synthetic().valid() {
		t.Fatal("isolated probes rejected")
	}
	for name, mutate := range map[string]func(*evidence){
		"missing control tag":   func(e *evidence) { e.Restricted.Control.Tagged = nil },
		"tagged control":        func(e *evidence) { e.Restricted.Control.Tagged = new(true) },
		"untagged denial":       func(e *evidence) { e.Restricted.Denied.Tagged = new(false) },
		"different spec":        func(e *evidence) { e.Restricted.Denied.Spec.CPUNum++ },
		"wrong control image":   func(e *evidence) { e.Restricted.Control.Image = e.Network },
		"wrong denied network":  func(e *evidence) { e.Restricted.Denied.Network = e.Image },
		"no fresh ticket":       func(e *evidence) { e.Expired.Recovery.FreshMaterial = false },
		"no joined node":        func(e *evidence) { e.Truncated.Recovery.Joined = false },
		"same node":             func(e *evidence) { e.Truncated.Recovery.NodeUID = e.Expired.Recovery.NodeUID },
		"unobserved new VM":     func(e *evidence) { e.Expired.Recovery.ObservedVM = e.Expired.VM },
		"old machine":           func(e *evidence) { e.Expired.Recovery.Machine = e.Expired.Machine },
		"wrong CP":              func(e *evidence) { e.Expired.Recovery.JoinedControlPlaneVM = e.Expired.VM },
		"old material":          func(e *evidence) { e.Expired.Recovery.IssuedAt = e.Expired.AttemptedAt },
		"premature join":        func(e *evidence) { e.Truncated.Recovery.JoinedAt = e.Truncated.Recovery.IssuedAt },
		"missing entrypoint":    func(e *evidence) { e.Restricted.Entrypoint = "" },
		"no restriction":        func(e *evidence) { e.Restricted = restriction{} },
		"different subject":     func(e *evidence) { e.Restricted.Control.Principal = e.Image },
		"wrong job":             func(e *evidence) { e.Restricted.Denied.AuditedJob = e.Network },
		"wrong VM lookup":       func(e *evidence) { e.Restricted.Denied.CheckedVM = e.Network },
		"generic policy denial": func(e *evidence) { e.Restricted.Denied.Result = "Denied" },
		"leaked root":           func(e *evidence) { e.Restricted.NoRootDisk = false },
		"wrong stage":           func(e *evidence) { e.Truncated.Stage = "Other" },
		"wrong recovery":        func(e *evidence) { e.Expired.Action = "Resend" },
		"unrecovered":           func(e *evidence) { e.Expired.Recovered = false },
		"not cleaned":           func(e *evidence) { e.Cleaned = false },
		"reused VM":             func(e *evidence) { e.Expired.VM = e.Samples[0].VM; e.Expired.ObservedVM = e.Expired.VM },
		"missing instance":      func(e *evidence) { e.Samples[1].Present = false },
		"rendered other nonce":  func(e *evidence) { e.Samples[1].RenderedNonce = e.Samples[0].Nonce },
		"replayed marker":       func(e *evidence) { e.Samples[1].SHA256 = e.Samples[0].SHA256 },
		"changed identity":      func(e *evidence) { e.Samples[0].Rendered = e.Samples[1].VM },
		"foreign image":         func(e *evidence) { e.Samples[0].Image = e.Network },
		"truncated":             func(e *evidence) { e.Samples[0].Bytes-- },
		"missing isolation":     func(e *evidence) { e.Samples[0].Isolated = false },
		"untested fallback":     func(e *evidence) { e.NoAlternative = false },
		"write after denial":    func(e *evidence) { e.RestrictedNoVM = false },
		"unexpired":             func(e *evidence) { e.Expired.ExpiredAt = e.Expired.AttemptedAt },
		"created cluster":       func(e *evidence) { e.Truncated.NoIndependentCluster = false },
		"resent":                func(e *evidence) { e.Expired.NoResubmit = false },
		"leak":                  func(e *evidence) { e.NoSensitiveOutput = false },
	} {
		e := synthetic()
		mutate(&e)
		if e.valid() {
			t.Error(name)
		}
	}
}

func TestTarget(t *testing.T) {
	e := synthetic()
	uid := func(i int) string { return fmt.Sprintf("%032x", i) }
	want := target{Version: "synthetic", Network: uid(100), Image: uid(101), Limit: 8192,
		Scope:  c.Scope{Platform: c.ZSvirt, Namespace: "test", ConnectionID: "connection", Project: "team"},
		Nonces: []string{uid(5), uid(6)}}
	plan := func(i int) intent { return intent{uid(i), uid(i + 1), uid(i + 2)} }
	want.Samples = []intent{{uid(3), uid(1), uid(7)}, {uid(4), uid(2), uid(8)}}
	want.Restricted.Principal = uid(50)
	want.Restricted.Entrypoint = gatewayEntry
	want.Restricted.Spec = spec{2, 4 << 30, 24 << 30}
	want.Restricted.Control, want.Restricted.Denied = plan(51), plan(54)
	want.ControlPlane, want.Expired, want.Truncated = plan(70), plan(10), plan(20)
	want.Replacement.Expired, want.Replacement.Truncated = plan(13), plan(23)
	if e.matches(want) {
		t.Fatal("synthetic release admitted")
	}
	want.Version = "1.2.0.62"
	e.Version = want.Version
	if !e.matches(want) {
		t.Fatal("matching release rejected")
	}
	// Each alternate record is internally coherent but belongs to another run.
	for name, swap := range map[string]func(*evidence){
		"sample": func(v *evidence) {
			g := &v.Samples[0]
			g.Machine, g.QueriedMachine, g.Job = uid(81), uid(81), uid(82)
			g.VM, g.QueriedVM, g.InstanceID, g.Rendered = uid(83), uid(83), uid(83), uid(83)
		},
		"gateway pair": func(v *evidence) {
			for i, s := range []*submission{&v.Restricted.Control, &v.Restricted.Denied} {
				d := plan(81 + i*3)
				s.Machine, s.VM, s.CheckedVM, s.Job, s.AuditedJob = d.Machine, d.VM, d.VM, d.Job, d.Job
			}
		},
		"gateway identity": func(v *evidence) {
			v.Restricted.Control.Principal, v.Restricted.Denied.Principal = uid(81), uid(81)
		},
		"gateway spec": func(v *evidence) {
			v.Restricted.Control.Spec.MemorySize *= 2
			v.Restricted.Denied.Spec.MemorySize *= 2
		},
		"native route": func(v *evidence) { v.Restricted.Entrypoint = "Native" },
		"expired": func(v *evidence) {
			r := &v.Expired
			r.Machine, r.VM, r.ObservedVM, r.Job = uid(81), uid(82), uid(82), uid(83)
		},
		"truncated": func(v *evidence) {
			r := &v.Truncated
			r.Machine, r.VM, r.ObservedVM, r.Job = uid(81), uid(82), uid(82), uid(83)
		},
		"replacement": func(v *evidence) {
			r := &v.Truncated.Recovery
			r.Machine, r.VM, r.ObservedVM, r.Job = uid(81), uid(82), uid(82), uid(83)
		},
		"control plane": func(v *evidence) {
			v.ControlPlane = plan(81)
			for _, r := range []*recovery{&v.Expired.Recovery, &v.Truncated.Recovery} {
				r.OriginalControlPlaneVM, r.JoinedControlPlaneVM = v.ControlPlane.VM, v.ControlPlane.VM
			}
		},
	} {
		other := synthetic()
		other.Version = want.Version
		swap(&other)
		if !other.valid() || other.matches(want) {
			t.Error(name)
		}
	}
	for name, change := range map[string]func(*target){
		"missing samples": func(v *target) { v.Samples = nil },
		"wrong sample job": func(v *target) {
			v.Samples = append([]intent(nil), v.Samples...)
			v.Samples[1].Job = uid(81)
		},
		"wrong control machine":   func(v *target) { v.Restricted.Control.Machine = uid(81) },
		"wrong denial job":        func(v *target) { v.Restricted.Denied.Job = uid(81) },
		"wrong expired VM":        func(v *target) { v.Expired.VM = uid(81) },
		"wrong truncated machine": func(v *target) { v.Truncated.Machine = uid(81) },
		"wrong replacement job":   func(v *target) { v.Replacement.Expired.Job = uid(81) },
		"version":                 func(v *target) { v.Version = "1.2.0.63" },
		"project":                 func(v *target) { v.Scope.Project = "other" },
		"image":                   func(v *target) { v.Image = v.Network },
		"network":                 func(v *target) { v.Network = v.Image },
		"limit":                   func(v *target) { v.Limit++ },
		"extra nonce":             func(v *target) { v.Nonces = append(v.Nonces, v.Network) },
		"different run":           func(v *target) { v.Nonces = []string{v.Image, v.Nonces[1]} },
	} {
		v := want
		change(&v)
		if e.matches(v) {
			t.Error(name)
		}
	}
}

func TestExplicitControlTag(t *testing.T) {
	data, err := json.Marshal(synthetic())
	if err != nil {
		t.Fatal(err)
	}
	for _, replacement := range []string{"", "\"Tagged\":null,"} {
		raw := strings.Replace(string(data), "\"Tagged\":false,", replacement, 1)
		var e evidence
		if issues, err := strict.UnmarshalStrict([]byte(raw), &e); err != nil || len(issues) > 0 || e.valid() {
			t.Error("missing or null control tag not rejected")
		}
	}
}
