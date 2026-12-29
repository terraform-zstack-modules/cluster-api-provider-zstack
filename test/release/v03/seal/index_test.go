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

package seal

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type archive map[string][]byte

func (a archive) add(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	key := digest(b)
	a[key] = b
	return key
}
func (a archive) open(key string) (io.ReadCloser, error) {
	if a[key] == nil {
		return nil, os.ErrNotExist
	}
	return io.NopCloser(bytes.NewReader(a[key])), nil
}

func example() (Index, archive) {
	a := archive{}
	now := time.Now().UTC().Truncate(time.Second)
	i := Index{Schema: Schema, Manager: a.add("manager"), Node: a.add("node"), Template: a.add("template"),
		Runtime: a.add("runtime"), Controller: a.add("controller"), Tools: a.add("tools"),
		FrozenAt: now, ValidUntil: now.Add(time.Hour), Sites: map[string]Site{}}
	n := 0
	id := func() string { n++; return fmt.Sprintf("aaaa0000-1111-2222-3333-%012d", n) }
	for _, p := range []string{Cloud, ZSvirt} {
		s := Site{SiteUID: id(), IdentityUID: id(), PolicyUID: id(), Project: p, ServerVersion: "5.7.0", SDK: "v0.0.10",
			Kubernetes: Kubernetes, Endpoint: Endpoint, Configuration: a.add(p + "-config")}
		s.Binding = Connection{p, "http://10.0.0.1:8080", p, fmt.Sprintf("%032d", 99)}
		s.ConnectionID = s.Binding.ID()
		if p == ZSvirt {
			s.SDK = "v1.2.0"
			s.ServerVersion = "1.2.0.5"
		}
		image := func(role, source string) string {
			n++
			id, storage := fmt.Sprintf("%032d", n), fmt.Sprintf("%032d", 999)
			n := int64(len(a[source]))
			readback := Readback{p, id, storage, source, source, "ExactQCOW2", n, n, 512}
			return a.add(Import{Platform: p, Role: role, ConnectionID: s.ConnectionID, Project: p,
				ServerVersion: s.ServerVersion, ImageID: id, Source: source, PlatformDigest: source, BackupStorageID: storage,
				Readback: a.add(readback), Comparison: readback.Comparison, ExportCleared: true,
				SourceBytes: n, ExportBytes: n, VirtualBytes: 512,
				ObservedAt: now.Add(-time.Hour), Ready: true})
		}
		s.ManagerImport = image("manager", i.Manager)
		s.NodeImport = image("node", i.Node)
		s.Rehearsal = a.add(Rehearsal{IdentityUID: s.IdentityUID, PolicyUID: s.PolicyUID,
			Platform: p, SiteUID: s.SiteUID, Project: p, ConnectionID: s.ConnectionID,
			TenantUID: id(), RequestUID: id(), Configuration: s.Configuration, ManagerImport: s.ManagerImport,
			NodeImport: s.NodeImport, Tools: i.Tools, Runtime: i.Runtime, Template: i.Template, Controller: i.Controller,
			Started: now.Add(-30 * time.Minute), Finished: now.Add(-time.Minute), ScopedAccess: true,
			MissingGrantDenied: true, MissingEvidenceDenied: true, Reclaimed: true, Archive: a.add(p + "-proof")})
		i.Sites[p] = s
	}
	return i, a
}

func TestCandidate(t *testing.T) {
	i, a := example()
	path := filepath.Join(t.TempDir(), "index")
	approved, e := Freeze(path, i, a.open)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = Freeze(path, i, a.open); e == nil {
		t.Fatal("overwrote existing candidate")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	idx, err := Verify(raw, approved, a.open)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = Verify(raw, digest([]byte("other")), a.open); err == nil {
		t.Fatal("wrong approval")
	}
	for name, s := range idx.Sites {
		if !idx.Matches(name, s.SiteUID, s.ConnectionID, s.Project, s.ServerVersion, s.SDK, s.Kubernetes, s.Endpoint,
			i.Manager, i.Node, i.Template, i.FrozenAt, i.ValidUntil) {
			t.Fatal("valid site")
		}
		if idx.Matches(name, s.SiteUID, s.ConnectionID, s.Project, s.ServerVersion, s.SDK, s.Kubernetes, s.Endpoint,
			i.Manager, i.Node, i.Template, i.FrozenAt, i.ValidUntil.Add(time.Second)) {
			t.Fatal("expired approval")
		}
	}
	for key, src := range a {
		a[key] = []byte("replaced")
		if _, e := Verify(raw, approved, a.open); e == nil {
			t.Fatal("archive drift")
		}
		a[key] = src
	}
	i.Sites[ZSvirt] = i.Sites[Cloud]
	if i.check(a.open) == nil {
		t.Fatal("cross-site replay")
	}
}

func TestExportProof(t *testing.T) {
	i, a := example()
	s := i.Sites[Cloud]
	var m Import
	if err := json.Unmarshal(a[s.NodeImport], &m); err != nil {
		t.Fatal(err)
	}
	check := func(item Import) bool {
		v := verifier{i, a.open, map[string]bool{}, map[string]int64{m.Source: m.SourceBytes}}
		return item.valid(v)
	}
	if !check(m) {
		t.Fatal("expected archived readback")
	}
	for _, change := range []func(*Import){
		func(x *Import) { x.ExportCleared = false },
		func(x *Import) { x.Readback = "" },
		func(x *Import) { x.Comparison = "QEMUCompare" },
		func(x *Import) { x.ExportBytes++ },
		func(x *Import) { x.SourceBytes++ },
		func(x *Import) { x.PlatformDigest = i.Manager },
		func(x *Import) { x.ImageID = x.BackupStorageID },
	} {
		bad := m
		change(&bad)
		if check(bad) {
			t.Fatal("unconfirmed readback")
		}
	}
}

func TestStableScope(t *testing.T) {
	i, _ := example()
	s := i.Sites[Cloud]
	if s.Binding.ID() == "" || !valid(guid, s.PolicyUID) || s.Binding.ID() != s.ConnectionID {
		t.Fatal("empty scope")
	}
	for _, change := range []func(*Connection){
		func(c *Connection) { c.AccountUUID = fmt.Sprintf("%032d", 77) },
		func(c *Connection) { c.Endpoint = "http://10.2.0.2:8080" },
		func(c *Connection) { c.Platform = ZSvirt },
		func(c *Connection) { c.Project = "other" },
	} {
		b := s.Binding
		change(&b)
		if b.ID() == s.ConnectionID {
			t.Fatal("scope drift")
		}
	}
}
