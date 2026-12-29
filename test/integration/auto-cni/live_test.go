//go:build livecni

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

package autocni_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	auto "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/cni"
)

// TestLiveInstall is deliberately excluded from ordinary builds. Its only
// target is an explicitly approved, disposable workload API.
func TestLiveInstall(t *testing.T) {
	dir := os.Getenv("CAPZ_CNI_DIR")
	meta, err := os.Lstat(dir)
	if err != nil || !filepath.IsAbs(dir) || !meta.IsDir() || meta.Mode().Perm() != 0700 {
		t.Fatal("private directory required")
	}
	read := func(name string) []byte {
		t.Helper()
		path := filepath.Join(dir, name)
		before, err := os.Lstat(path)
		if err != nil || !before.Mode().IsRegular() || before.Mode().Perm() != 0600 {
			t.Fatal("expected protected input", name)
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatal("cannot open", name)
		}
		defer func() { _ = f.Close() }()
		after, err := f.Stat()
		if err != nil || !os.SameFile(before, after) || after.Size() > 1<<20 {
			t.Fatal("unsafe input", name)
		}
		raw, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
		if err != nil || int64(len(raw)) != after.Size() {
			t.Fatal("incomplete input", name)
		}
		return raw
	}
	var approved struct {
		Plan         auto.Plan
		ClientSHA256 string
		ValidUntil   time.Time
	}
	digest := func(data []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(data)) }
	raw := read("plan.json")
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if digest(raw) != os.Getenv("CAPZ_CNI_APPROVED") ||
		decoder.Decode(&approved) != nil || decoder.Decode(new(any)) != io.EOF {
		t.Fatal("unapproved installation plan")
	}
	lock := read("runtime-lock.json")
	auth := auto.Authority{CA: read("ca.pem"), Certificate: read("client.pem"), Key: read("client.key")}
	defer clear(auth.Key)
	if digest(auth.Certificate) != approved.ClientSHA256 {
		t.Fatal("unapproved client certificate")
	}
	for attempt := range 31 {
		if time.Until(approved.ValidUntil) < 4*time.Minute {
			t.Fatal("insufficient authorization window")
		}
		result, err := approved.Plan.Reconcile(t.Context(), auth, lock)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("attempt %d %+v", attempt+1, result)
		if !result.Installed || (attempt > 0 && result.RuntimeCreated+result.ObjectsCreated != 0) {
			t.Fatal("incomplete installation or unexpected recreation")
		}
		if attempt > 0 && result.CalicoReady && result.DNSReady {
			return
		}
		select {
		case <-t.Context().Done():
			t.Fatal("cancelled")
		case <-time.After(10 * time.Second):
		}
	}
	t.Fatal("network did not converge")
}
