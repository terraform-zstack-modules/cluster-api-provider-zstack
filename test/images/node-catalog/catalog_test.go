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
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
)

type artifact = delivery.Artifact
type catalog delivery.Catalog
type profile = delivery.Profile
type mapping = delivery.Mapping
type entry = delivery.Entry
type rejection = delivery.Rejection

func (c catalog) resolve(a artifact, target profile) (mapping, *rejection) {
	if !a.Synthetic || !c.Synthetic {
		return mapping{}, &rejection{Field: "/synthetic", Remedy: "Use synthetic fixtures only"}
	}
	return delivery.Catalog(c).Resolve(a, target)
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
	if !policy.Synthetic || !a.Synthetic || !c.Synthetic || len(c.Imports) != 2 ||
		a.PlatformImport != c.Imports[0].Mapping ||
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
		if err != nil || got.Namespace != target.Namespace || got.ConnectionID != target.ConnectionID ||
			got.Project != target.Project || got.Platform != target.Platform || got.ImageID != target.ImageID ||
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
		row := &c.Imports[0]
		row.Platform, row.Namespace = target.Platform, target.Namespace
		row.ConnectionID, row.Project = target.ConnectionID, target.Project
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
