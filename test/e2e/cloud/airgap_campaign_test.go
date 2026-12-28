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

package cloud

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/campaign"
)

func TestCloudAirgapEvidence(t *testing.T) {
	dir, hasDir := os.LookupEnv("CAPZ_CLOUD_AIRGAP_DIR")
	plan, hasPlan := os.LookupEnv("CAPZ_CLOUD_AIRGAP_PLAN_SHA256")
	replay, hasReplay := os.LookupEnv("CAPZ_CLOUD_AIRGAP_REPLAY_SHA256")
	if !hasDir && !hasPlan && !hasReplay {
		t.Skip("protected Cloud campaign and independent approvals required")
	}
	summary, err := campaign.Verify(dir, "cloud", plan, replay)
	if err != nil {
		t.Fatal(err)
	}
	report, err := json.Marshal(summary)
	if err != nil {
		t.Fatal("cannot serialize campaign metrics")
	}
	t.Log(string(report))
}
