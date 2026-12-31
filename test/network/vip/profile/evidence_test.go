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

package profile_test

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/vip"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

// Freeze each independent audit. Any changed decision needs review before
// changing this baseline. A changed report cannot itself enable a VIP.
func TestDecisionEvidence(t *testing.T) {
	for platform, digest := range map[c.Platform]string{
		c.Cloud:  "e03f212ba619fb78c8b726cb023477999fff1011da3df3fd1df869b148d23c14",
		c.ZSvirt: "c7f52e64ccf977e9f67dcde593b256c3dcc47231cfd1be90c7c06642f8298ba2",
	} {
		report, verdict := lease.VIPReport(platform)
		raw, err := os.ReadFile(filepath.Join("../../../..", report))
		if err != nil || verdict != "Blocked" || fmt.Sprintf("%x", sha256.Sum256(raw)) != digest {
			t.Fatalf("%s: recheck the independent audit and release decision", platform)
		}
		if vip.CheckMode(platform, lease.KubeVIP) == nil || vip.CheckMode(platform, lease.ExternalTCP) != nil {
			t.Fatalf("%s: unexpected entry modes", platform)
		}
	}
}
