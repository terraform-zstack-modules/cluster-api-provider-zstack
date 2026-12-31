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

package matrix

import (
	"io"
	"strings"
	"testing"
	"time"

	u "github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/unattended"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/unattended/site"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/release/v03/seal"
)

func TestAnnex(t *testing.T) {
	const body = "independent capture"
	pin := u.Digest([]byte(body))
	for _, s := range []string{body, body + " changed", ""} {
		read := opener(func(string) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(s)), nil })
		if read.matches(pin) != (s == body) {
			t.Fatal("invalid archive decision")
		}
		if _, err := Verify(nil, pin, read, site.Input{Candidate: pin}, site.Input{Candidate: pin}); err == nil {
			t.Fatal("missing seal accepted")
		}
	}
}

// Exercise binding and reporting after the independent seal and ledger
// validators have run. Test data here never enters a release archive.
func TestJoin(t *testing.T) {
	const body = "approved evidence"
	pin := u.Digest([]byte(body))
	open := func(key string) (io.ReadCloser, error) {
		if key != pin {
			return nil, u.ErrEvidence
		}
		return io.NopCloser(strings.NewReader(body)), nil
	}
	from := time.Unix(100, 0).UTC()
	until := from.Add(time.Hour)
	idx := seal.Index{FrozenAt: from, ValidUntil: until, Sites: map[string]seal.Site{seal.Cloud: {SiteUID: "original"}}}
	r := site.Result{Plan: u.Plan{Platform: seal.Cloud, SiteUID: "original", Candidate: pin, From: from, Until: until},
		Origins: []string{pin}, Retained: []string{pin, pin, pin, pin},
		Report: u.Report{Platform: seal.Cloud, Streak: 3, Samples: 48, Maximum: time.Minute,
			Rounds: []u.Round{{Outcome: "Failed"}}}}
	for range 6 {
		r.Special.Cases = append(r.Special.Cases, site.Case{Origin: pin, Recovery: pin})
	}
	for range 3 {
		r.Report.Rounds = append(r.Report.Rounds, u.Round{Outcome: "Passed"})
		r.Special.Interruptions = append(r.Special.Interruptions, site.Outage{Origin: pin})
		r.Special.InterruptionNanos = append(r.Special.InterruptionNanos, int64(time.Minute*2))
	}
	row, err := summarize(idx, pin, open, r)
	if err != nil || row.Failed != 1 || len(row.Interruptions) != 3 || row.Interruptions[0] != 2*time.Minute {
		t.Fatal("incorrect history")
	}
	for _, edit := range []func(*site.Result){
		func(v *site.Result) { v.Plan.SiteUID = "other" },
		func(v *site.Result) { v.Plan.Candidate = "different" },
		func(v *site.Result) { v.Plan.Until = until.Add(time.Nanosecond) },
		func(v *site.Result) { v.Report.Maximum++ },
		func(v *site.Result) { v.Report.Streak-- },
		func(v *site.Result) { v.Origins = []string{"missing"} },
		func(v *site.Result) { v.Retained = nil },
		func(v *site.Result) { v.Special.Interruptions = nil },
		func(v *site.Result) { v.Special.Cases = nil },
	} {
		bad := r
		edit(&bad)
		if _, err = summarize(idx, pin, open, bad); err == nil {
			t.Fatal("unverified join")
		}
	}
}

func TestRehearsalIsolation(t *testing.T) {
	seen := identities{}
	if !seen.fresh("id1", "policy1") || !seen.fresh("id2", "policy2") {
		t.Fatal("fresh deployment rejected")
	}
	for _, pair := range [][2]string{{"id1", "new"}, {"new", "policy2"},
		{"policy1", "id2"}, {"same", "same"}, {"", "last"}} {
		if seen.fresh(pair[0], pair[1]) {
			t.Fatal("identity reuse")
		}
	}
}
