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

package catalog_test

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

// Test projections of the producer, signed-off evidence and platform records.
// This package has no runtime registry, credential provider or platform adapter.
type key struct {
	contracts.Scope
	Architecture, Version string
}

type mapping struct {
	key
	ConnectionSecret, ImageID, SourceDigest string
	Visible                                 bool
}

type entry struct {
	mapping
	DisplayName, RoleReportDigest, State string
}

type artifact struct {
	Synthetic  bool
	BuildInput struct {
		OS, Source, Revision, SourceDigest                           string
		Architecture, Kubernetes, LockDigest, OfflineImageListDigest string
		Firmware, Disk, NIC, Bootstrap, LocalDatasource              string

		Dependencies map[string]struct{ Source, Digest, Version string }
	}
	BuildOutput struct {
		Version, FileDigest, LockDigest, SourceRevision, Format string
		IdentityClean, OfflineInitAndJoin                       bool
		CompressedBytes, VirtualBytes                           int64
	}
	Roles          map[string]struct{ Version, FileDigest string }
	PlatformImport mapping
}

type approval struct {
	Version, Kubernetes, Architecture, SourceRevision, LockDigest, FileDigest, RoleReportDigest string
}

type catalog struct {
	Synthetic bool
	Approval  approval
	Imports   []entry
}

type profile struct {
	contracts.Scope
	ConnectionSecret, NodeVersion, ImageID string
}

type rejection struct{ Field, Remedy string }

var hashPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func dependencies(a artifact) *rejection {
	in := a.BuildInput
	required := []string{"kernel", "cloud-init", "containerd", "runc", "kubeadm", "kubelet", "calico"}
	for _, name := range required {
		dep, ok := in.Dependencies[name]
		path := "/buildInput/dependencies/" + name
		if !ok || strings.TrimSpace(dep.Version) == "" {
			return &rejection{path, "Restore the pinned dependency"}
		}
		if strings.TrimSpace(dep.Source) == "" {
			return &rejection{path + "/source", "Supply the upstream source"}
		}
		if !hashPattern.MatchString(dep.Digest) {
			return &rejection{path + "/digest", "Verify the package checksum"}
		}
		if (name == "kubeadm" || name == "kubelet") && dep.Version != in.Kubernetes {
			return &rejection{path + "/version", "Match the Kubernetes patch version"}
		}
	}
	if len(in.Dependencies) != len(required) {
		return &rejection{"/buildInput/dependencies", "Review unexpected dependencies and approve a new lock"}
	}
	return nil
}

func verify(a artifact, p approval) *rejection {
	in, out := a.BuildInput, a.BuildOutput
	for _, check := range []struct {
		ok    bool
		field string
	}{
		{a.Synthetic, "/synthetic"},
		{in.OS == "Ubuntu 24.04 LTS", "/buildInput/os"},
		{in.Firmware == "BIOS", "/buildInput/firmware"},
		{in.Disk == "VirtIO", "/buildInput/disk"},
		{in.NIC == "VirtIO", "/buildInput/nic"},
		{in.Bootstrap == "cloud-init", "/buildInput/bootstrap"},
		{in.LocalDatasource == "NoCloud", "/buildInput/localDatasource"},
		{strings.TrimSpace(in.Source) != "", "/buildInput/source"},
		{strings.TrimSpace(in.Revision) != "", "/buildInput/revision"},
		{hashPattern.MatchString(in.SourceDigest), "/buildInput/sourceDigest"},
		{hashPattern.MatchString(in.OfflineImageListDigest), "/buildInput/offlineImageListDigest"},
		{in.Kubernetes == p.Kubernetes && p.Kubernetes == "v1.37.4", "/buildInput/kubernetes"},
		{in.Architecture == p.Architecture && p.Architecture == "x86_64", "/buildInput/architecture"},
		{hashPattern.MatchString(p.LockDigest) && in.LockDigest == p.LockDigest, "/buildInput/lockDigest"},
		{out.LockDigest == p.LockDigest, "/buildOutput/lockDigest"},
		{out.Version == p.Version && strings.TrimSpace(p.Version) != "", "/buildOutput/version"},
		{out.SourceRevision == p.SourceRevision && strings.TrimSpace(p.SourceRevision) != "", "/buildOutput/sourceRevision"},
		{hashPattern.MatchString(p.FileDigest) && out.FileDigest == p.FileDigest, "/buildOutput/fileDigest"},
		{out.Format == "qcow2", "/buildOutput/format"},
		{out.VirtualBytes > 0, "/buildOutput/virtualBytes"},
		{out.CompressedBytes > 0, "/buildOutput/compressedBytes"},
		{out.IdentityClean, "/buildOutput/identityClean"},
		{out.OfflineInitAndJoin, "/buildOutput/offlineInitAndJoin"},
		{hashPattern.MatchString(p.RoleReportDigest), "/approval/roleReportDigest"},
	} {
		if !check.ok {
			return &rejection{check.field, "Reconcile with verified build and role evidence"}
		}
	}
	for _, role := range []string{"init", "join"} {
		if a.Roles[role].Version != p.Version {
			return &rejection{"/roles/" + role + "/version", "Retest both roles on the same release"}
		}
		if a.Roles[role].FileDigest != p.FileDigest {
			return &rejection{"/roles/" + role + "/fileDigest", "Retest both roles on the same disk"}
		}
	}
	return dependencies(a)
}

const (
	platformField   = "platform"
	namespaceField  = "namespace"
	connectionField = "connectionID"
	projectField    = "project"
	other           = "other"
	imports         = "/platformImport"
	connection      = imports + "/connectionID"
	image           = imports + "/imageID"
	report          = imports + "/roleReportDigest"
	cloud           = "cloud"
)

// Use an independently approved target ID solely for field-level diagnostics.
// A record in another scope can never be returned, even if its ID matches.
func (c catalog) mismatch(want key, id string) *rejection {
	for _, row := range c.Imports {
		if row.ImageID != id || id == "" {
			continue
		}
		for _, part := range []struct {
			same  bool
			field string
		}{
			{row.Platform == want.Platform, platformField},
			{row.Namespace == want.Namespace, namespaceField},
			{row.ConnectionID == want.ConnectionID, connectionField},
			{row.Project == want.Project, projectField},
			{row.Architecture == want.Architecture, "architecture"},
			{row.Version == want.Version, "version"},
		} {
			if !part.same {
				return &rejection{imports + "/" + part.field, "Recheck the registered import key"}
			}
		}
	}
	return &rejection{imports, "Register this exact scope and version"}
}

func (c catalog) resolve(a artifact, target profile) (mapping, *rejection) {
	p := c.Approval
	if !c.Synthetic {
		return mapping{}, &rejection{"/synthetic", "Use synthetic fixtures only"}
	}
	if err := verify(a, p); err != nil {
		return mapping{}, err
	}
	if target.Platform != contracts.Cloud && target.Platform != contracts.ZSvirt {
		return mapping{}, &rejection{imports + "/platform", "Select a recognized platform"}
	}
	if strings.TrimSpace(target.Namespace) == "" {
		return mapping{}, &rejection{imports + "/namespace", "Check the authorized namespace"}
	}
	if strings.TrimSpace(target.Project) == "" {
		return mapping{}, &rejection{imports + "/project", "Check the authenticated project"}
	}
	if strings.TrimSpace(target.ConnectionID) == "" {
		return mapping{}, &rejection{connection, "Restore the registered connection ID"}
	}
	want := key{target.Scope, p.Architecture, target.NodeVersion}
	if want.Version != p.Version {
		return mapping{}, &rejection{"/nodeRelease", "Select the approved release"}
	}
	var selected *entry
	for i := range c.Imports {
		row := &c.Imports[i]
		if row.key != want {
			continue
		}
		if selected != nil {
			return mapping{}, &rejection{imports, "Resolve conflicting records for this scope"}
		}
		selected = row
	}
	if selected == nil {
		return mapping{}, c.mismatch(want, target.ImageID)
	}
	return match(*selected, target, p)
}

func match(row entry, target profile, p approval) (mapping, *rejection) {
	switch {
	case row.ConnectionSecret != target.ConnectionSecret || strings.TrimSpace(row.ConnectionSecret) == "":
		return mapping{}, &rejection{imports + "/connectionSecret", "Recheck the namespace-local reference"}
	case row.SourceDigest != p.FileDigest:
		return mapping{}, &rejection{imports + "/sourceDigest", "Verify the original QCOW2 digest"}
	case row.RoleReportDigest != p.RoleReportDigest:
		return mapping{}, &rejection{report, "Supply role evidence bound to this disk"}
	case strings.TrimSpace(row.ImageID) == "" || row.ImageID != target.ImageID:
		return mapping{}, &rejection{image, "Reconcile the approved target ID with the import"}
	case !row.Visible:
		return mapping{}, &rejection{imports + "/visible", "Refresh project visibility"}
	case row.State != "Ready":
		return mapping{}, &rejection{imports + "/state", "Verify current availability"}
	}
	return row.mapping, nil
}

func read[T any](t *testing.T, path string, strict bool) T {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var value T
	if strict {
		unsafe := regexp.MustCompile(`(?i)password|private key|token|user.?data|` +
			`[a-f0-9]{32}|[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}`)
		if unsafe.Match(regexp.MustCompile(`sha256:[0-9a-f]{64}`).ReplaceAll(data, nil)) {
			t.Fatal("unexpected sensitive or platform identifier")
		}
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if !json.Valid(data) || dec.Decode(&value) != nil {
			t.Fatal("unexpected fixture fields")
		}
	} else if json.Unmarshal(data, &value) != nil {
		t.Fatal("invalid upstream fixture")
	}
	return value
}

func examples(t *testing.T) (artifact, catalog, map[string]profile) {
	t.Helper()
	a := read[artifact](t, "../node-contract/fixtures/artifact.json", false)
	c := read[catalog](t, "fixtures/catalog.json", true)
	policy := read[struct {
		Synthetic bool
		Profiles  map[string]profile
	}](t, "../../fixtures/connection/policy.json", false)
	if !policy.Synthetic || len(c.Imports) != 2 || a.PlatformImport != c.Imports[0].mapping ||
		c.Imports[0].DisplayName != c.Imports[1].DisplayName || c.Imports[0].ImageID == c.Imports[1].ImageID {
		t.Fatal("expected two distinct imports with the same display name")
	}
	return a, c, policy.Profiles
}

// Model the consumer boundary only. Nothing is submitted to a cloud adapter.
func preview(c catalog, a artifact, target profile, create func(contracts.CreateRequest)) (mapping, *rejection) {
	got, err := c.resolve(a, target)
	if err == nil {
		create(contracts.CreateRequest{ImageID: got.ImageID})
	}
	return got, err
}

func TestScope(t *testing.T) {
	a, c, profiles := examples(t)
	for _, name := range []string{cloud, "zsvirt"} {
		target := profiles[name]
		var calls []contracts.CreateRequest
		got, err := preview(c, a, target, func(r contracts.CreateRequest) { calls = append(calls, r) })
		if len(calls) != 1 || calls[0].ImageID != target.ImageID {
			t.Fatal("unexpected downstream preview")
		}
		if err != nil || got.Scope != target.Scope || got.ImageID != target.ImageID ||
			got.SourceDigest != a.Roles["init"].FileDigest || got.SourceDigest != a.Roles["join"].FileDigest {
			t.Fatalf("incorrect synthetic resolution for %s", name)
		}
	}
}

func reject(t *testing.T, c catalog, a artifact, target profile, field string) {
	t.Helper()
	got, err := preview(c, a, target, func(contracts.CreateRequest) { t.Fatal("create after rejection") })
	if err == nil || err.Field != field || err.Remedy == "" || got != (mapping{}) {
		t.Fatalf("expected rejection at %s, got %v", field, err)
	}
}

func TestIncompleteScope(t *testing.T) {
	for _, tc := range []struct {
		field  string
		change func(*contracts.Scope)
	}{
		{platformField, func(s *contracts.Scope) { s.Platform = "" }},
		{platformField, func(s *contracts.Scope) { s.Platform = other }},
		{namespaceField, func(s *contracts.Scope) { s.Namespace = " " }},
		{connectionField, func(s *contracts.Scope) { s.ConnectionID = "" }},
		{projectField, func(s *contracts.Scope) { s.Project = "" }},
	} {
		a, c, p := examples(t)
		target := p[cloud]
		tc.change(&target.Scope)
		c.Imports[0].Scope = target.Scope
		reject(t, c, a, target, imports+"/"+tc.field)
	}
}

func TestReject(t *testing.T) {
	a, c, profiles := examples(t)
	target := profiles[cloud]
	for field, change := range map[string]func(*profile){
		platformField:   func(p *profile) { p.Platform = contracts.ZSvirt },
		namespaceField:  func(p *profile) { p.Namespace = "team-b" },
		projectField:    func(p *profile) { p.Project = "project-b" },
		connectionField: func(p *profile) { p.ConnectionID = "conn-cloud-02" },
	} {
		wrong := target
		change(&wrong)
		reject(t, c, a, wrong, imports+"/"+field)
	}
	target.ConnectionID = ""
	reject(t, c, a, target, connection)
	target = profiles[cloud]
	target.NodeVersion = "old"
	reject(t, c, a, target, "/nodeRelease")
	target = profiles[cloud]
	for _, test := range []struct {
		field  string
		change func(*entry)
	}{
		{connection, func(r *entry) { r.ConnectionID = "" }},
		{imports + "/connectionSecret", func(r *entry) { r.ConnectionSecret = "" }},
		{imports + "/architecture", func(r *entry) { r.Architecture = "arm64" }},
		{imports + "/version", func(r *entry) { r.Version = other }},
		{image, func(r *entry) { r.ImageID = "" }},
		{image, func(r *entry) { r.ImageID = other }},
		{report, func(r *entry) { r.RoleReportDigest = "" }},
		{imports + "/sourceDigest", func(r *entry) { r.SourceDigest = a.BuildInput.SourceDigest }},
		{imports + "/state", func(r *entry) { r.State = "Deleted" }},
		{imports + "/visible", func(r *entry) { r.Visible = false }},
	} {
		mutated := c
		mutated.Imports = slices.Clone(c.Imports)
		test.change(&mutated.Imports[0])
		reject(t, mutated, a, target, test.field)
	}
	c.Imports = nil
	reject(t, c, a, target, imports)
}

func TestProvenance(t *testing.T) {
	for _, test := range []struct {
		field  string
		change func(*artifact)
	}{
		{"/buildInput/firmware", func(a *artifact) { a.BuildInput.Firmware = "UEFI" }},
		{"/buildInput/disk", func(a *artifact) { a.BuildInput.Disk = "SATA" }},
		{"/buildInput/nic", func(a *artifact) { a.BuildInput.NIC = "e1000" }},
		{"/buildInput/bootstrap", func(a *artifact) { a.BuildInput.Bootstrap = other }},
		{"/buildInput/localDatasource", func(a *artifact) { a.BuildInput.LocalDatasource = other }},
		{"/buildInput/dependencies", func(a *artifact) {
			a.BuildInput.Dependencies["extra"] = a.BuildInput.Dependencies["kernel"]
		}},
		{"/buildInput/dependencies/kubeadm/source", func(a *artifact) {
			dep := a.BuildInput.Dependencies["kubeadm"]
			dep.Source = " "
			a.BuildInput.Dependencies["kubeadm"] = dep
		}},
		{"/buildInput/dependencies/kubeadm", func(a *artifact) { delete(a.BuildInput.Dependencies, "kubeadm") }},
		{"/buildOutput/fileDigest", func(a *artifact) { a.BuildOutput.FileDigest = a.BuildInput.SourceDigest }},
		{"/buildOutput/sourceRevision", func(a *artifact) { a.BuildOutput.SourceRevision = "" }},
		{"/buildOutput/lockDigest", func(a *artifact) { a.BuildOutput.LockDigest = "" }},
		{"/buildOutput/identityClean", func(a *artifact) { a.BuildOutput.IdentityClean = false }},
		{"/buildOutput/offlineInitAndJoin", func(a *artifact) { a.BuildOutput.OfflineInitAndJoin = false }},
		{"/roles/join/version", func(a *artifact) { delete(a.Roles, "join") }},
	} {
		a, c, p := examples(t)
		test.change(&a)
		reject(t, c, a, p[cloud], test.field)
	}
}

func (c *catalog) register(row entry) {
	if !slices.Contains(c.Imports, row) {
		c.Imports = append(c.Imports, row)
	}
}

func TestWithdrawal(t *testing.T) {
	a, c, p := examples(t)
	target := p[cloud]
	existing, err := c.resolve(a, target)
	if err != nil {
		t.Fatal(err)
	}
	row := c.Imports[0]
	c.register(row)
	if len(c.Imports) != 2 {
		t.Fatal("duplicate registration")
	}
	row.ImageID = "image-demo-3"
	c.register(row)
	reject(t, c, a, target, imports)
	c.Imports = c.Imports[:2]
	row.Version = "node-demo-2"
	row.SourceDigest = "sha256:" + strings.Repeat("8", 64)
	row.RoleReportDigest = "sha256:" + strings.Repeat("9", 64)
	next := c
	next.Approval.Version = row.Version
	next.Approval.FileDigest = row.SourceDigest
	next.Approval.RoleReportDigest = row.RoleReportDigest
	newer := a
	newer.Roles = maps.Clone(a.Roles)
	newer.BuildOutput.Version = row.Version
	newer.BuildOutput.FileDigest = row.SourceDigest
	newTarget := target
	newTarget.NodeVersion = row.Version
	newTarget.ImageID = row.ImageID
	reject(t, next, newer, newTarget, "/roles/init/version")
	for role, ref := range newer.Roles {
		ref.Version = row.Version
		ref.FileDigest = row.SourceDigest
		newer.Roles[role] = ref
	}
	reject(t, next, newer, newTarget, imports)
	next.register(row)
	if result, problem := next.resolve(newer, newTarget); problem != nil || result.ImageID != row.ImageID {
		t.Fatal("newly approved release unavailable")
	}
	next.Imports[2].State = "Withdrawn"
	reject(t, next, newer, newTarget, imports+"/state")
	next.Approval = c.Approval
	if restored, problem := next.resolve(a, target); problem != nil || restored != existing {
		t.Fatal("withdrawal modified the original binding")
	}
}
