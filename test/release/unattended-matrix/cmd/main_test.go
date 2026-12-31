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

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestNoPartialOutput(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "private")
	if err := os.WriteFile(f, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "alias")
	if err := os.Symlink(f, link); err != nil {
		t.Fatal(err)
	}
	if _, err := record(link); err == nil {
		t.Fatal("link accepted")
	}
	for _, args := range [][]string{nil, {f, f, dir}, {link, f, dir}} {
		var out bytes.Buffer
		if run(args, &out) == nil || out.Len() != 0 {
			t.Fatal("unapproved output")
		}
	}
}

func TestRecordLimits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pins")
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if b, err := record(path); err != nil || string(b) != "{}" {
		t.Fatal("private record rejected")
	}
	if err := os.Chmod(path, 0640); err != nil {
		t.Fatal(err)
	}
	if _, err := record(path); err == nil {
		t.Fatal("group-readable input accepted")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, (2<<20)+1); err != nil {
		t.Fatal(err)
	}
	if _, err := record(path); err == nil {
		t.Fatal("oversized record accepted")
	}
}
