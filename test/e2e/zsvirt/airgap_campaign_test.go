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

package zsvirt

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/campaign"
)

type assessment struct {
	Platform string
	Status   string
	Evidence *campaign.Summary `json:",omitempty"`
}

const (
	cloud      = "cloud"
	virt       = "zsvirt"
	verified   = "Verified"
	unverified = "Unverified"
	rejected   = "Rejected"
)

type report struct {
	Platforms            [2]assessment
	DualPlatformVerified bool
}

type verifier func(string, string, string, string) (campaign.Summary, error)

func assess(platform, prefix string, lookup func(string) (string, bool), verify verifier) assessment {
	dir, d := lookup(prefix + "DIR")
	plan, p := lookup(prefix + "PLAN_SHA256")
	replay, r := lookup(prefix + "REPLAY_SHA256")
	a := assessment{Platform: platform, Status: unverified}
	if !d && !p && !r {
		return a
	}
	a.Status = rejected
	if !d || !p || !r || dir == "" || plan == "" || replay == "" {
		return a
	}
	s, err := verify(dir, platform, plan, replay)
	if err == nil && s.Platform == platform {
		a.Status = verified
		a.Evidence = &s
	}
	return a
}

func combined(a, b assessment) report {
	out := report{Platforms: [2]assessment{a, b}}
	if a.Status != verified || b.Status != verified || a.Platform != cloud || b.Platform != virt {
		return out
	}
	out.DualPlatformVerified = campaign.Compatible(*a.Evidence, *b.Evidence)
	return out
}

func TestZSvirtAirgapEvidence(t *testing.T) {
	a := assess(cloud, "CAPZ_CLOUD_AIRGAP_", os.LookupEnv, campaign.Verify)
	b := assess(virt, "CAPZ_ZSVIRT_AIRGAP_", os.LookupEnv, campaign.Verify)
	out := combined(a, b)
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal("cannot serialize platform reports")
	}
	t.Log(string(raw))
	if a.Status == unverified && b.Status == unverified {
		t.Skip("protected campaign and independent approvals required")
	}
	if a.Status == rejected || b.Status == rejected {
		t.Fatal("invalid or incomplete campaign inputs")
	}
	if b.Status == unverified {
		t.Skip("ZSvirt unverified")
	}
	if a.Status == verified && !out.DualPlatformVerified {
		t.Fatal("campaigns do not describe the same release")
	}
}

func TestSeparateConclusions(t *testing.T) {
	fixture := func(_ string, platform string, _, _ string) (campaign.Summary, error) {
		return campaign.Summary{Platform: platform, Head: platform, CandidateSHA256: "same", Manager: "m",
			Node: "n", Kubernetes: "k", ManagerBytes: 1, NodeBytes: 2}, nil
	}
	present := func(string) (string, bool) { return "supplied", true }
	missing := func(string) (string, bool) { return "", false }
	a := assess(cloud, "", present, fixture)
	b := assess(virt, "", present, fixture)
	if combined(a, b).DualPlatformVerified {
		t.Fatal("matching metadata without independent sources accepted")
	}
	for _, platform := range []string{cloud, virt} {
		empty := assess(platform, "", missing, fixture)
		partial := assess(platform, "", func(k string) (string, bool) { return "dir", k == "DIR" }, fixture)
		invalid := assess(platform, "", present, func(_, _, _, _ string) (campaign.Summary, error) {
			return campaign.Summary{}, os.ErrInvalid
		})
		if empty.Status != unverified || partial.Status != rejected || invalid.Status != rejected {
			t.Fatal("missing and rejected evidence conflated")
		}
		for _, absent := range []assessment{empty, partial, invalid} {
			x, y, ok := a, absent, 0
			if platform == cloud {
				x, y, ok = absent, b, 1
			}
			out := combined(x, y)
			if out.DualPlatformVerified || out.Platforms[ok].Status != verified || out.Platforms[1-ok].Evidence != nil {
				t.Fatal("cross-platform promotion or loss")
			}
		}
	}
}
