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
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
)

func TestProcessBoundary(t *testing.T) {
	var grantSample delivery.AccessGrant
	var requestSample delivery.AccessRequest
	if !read("../grant.json", &grantSample, false) || !read("../request.json", &requestSample, false) ||
		grantSample.AccessRequest != requestSample {
		t.Fatal("grant example")
	}
	root := t.TempDir()
	audit := filepath.Join(root, "audit")
	grant := filepath.Join(root, "grant")
	if os.WriteFile(audit, nil, 0600) != nil || os.WriteFile(grant, []byte(`{"principal":"private-input"}`), 0600) != nil {
		t.Fatal("fixture")
	}
	var g delivery.AccessGrant
	if read(grant, &g, true) || os.Chmod(grant, 0400) != nil || !read(grant, &g, true) {
		t.Fatal("unprotected grant")
	}
	f, err := os.CreateTemp(root, "output")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	if pipe(f) {
		t.Fatal("accepted regular file")
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close(); _ = w.Close() })
	if !pipe(w) {
		t.Fatal("required anonymous Linux pipe")
	}
	if run([]string{"--audit", audit, "--request", grant}, f) != delivery.ErrAccessDenied {
		t.Fatal("unverified output")
	}
	data, err := os.ReadFile(audit)
	var ev delivery.AccessEvent
	if err != nil || json.Unmarshal(data, &ev) != nil || ev.Result != "Denied" ||
		bytes.Contains(data, []byte("private-input")) {
		t.Fatal("audit leak")
	}
	if info, err := f.Stat(); err != nil || info.Size() != 0 {
		t.Fatal("output leak")
	}
	if os.Chmod(audit, 0644) != nil {
		t.Fatal("permissions")
	}
	if _, err := openLog(audit); err == nil {
		t.Fatal("unsafe audit log")
	}
}
