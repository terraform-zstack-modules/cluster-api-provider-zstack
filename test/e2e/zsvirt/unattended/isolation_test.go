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

package unattended

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	u "github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/unattended"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/unattended/site"
)

func TestZSvirtRejectsForeignLedgerBeforeReadingAnnex(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	input := site.Input{
		Dir: dir, Candidate: u.Digest([]byte("candidate")), Special: u.Digest([]byte("special")),
		Checkpoint: u.Checkpoint{Plan: u.Digest([]byte("plan")), Head: u.Digest([]byte("head")), Count: 3},
	}
	for _, tc := range []struct {
		platform, candidate string
		cause               error
	}{
		{"cloud", input.Candidate, u.ErrLedger},
		{"zsvirt", u.Digest([]byte("other")), u.ErrLedger},
		{"zsvirt", input.Candidate, u.ErrEvidence},
	} {
		raw, err := json.Marshal(u.Ledger{Plan: u.Plan{Platform: tc.platform, Candidate: tc.candidate}})
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, "ledger.json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err = site.Replay(input, "zsvirt"); !errors.Is(err, tc.cause) {
			t.Fatalf("unexpected evidence decision: %v", err)
		}
	}
}
