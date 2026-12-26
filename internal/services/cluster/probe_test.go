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

package cluster

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestProbeEvidence(t *testing.T) {
	r := sampleRound(t).observe(t, "")
	now := time.Now()
	id := strings.Repeat("a", 32)
	body := "capz-" + id
	e := ProbeEvidence{Round: id, StartedAt: r.ObservedAt, FinishedAt: now, Cleaned: true, Members: r.ProbeMembers(),
		ClusterUID: r.ClusterUID, Version: r.Version, Client: ProbeIdentity(r.Members[1]), Server: ProbeIdentity(r.Members[2]),
		PodIP: body, ClusterIP: body, DNS: body, Result: ProbePassed}
	slices.Reverse(r.Members)
	if e.Reason(r, now, time.Minute) != ProbePassed {
		t.Fatal("order changed identity")
	}
	for name, mutate := range map[string]func(*ProbeEvidence, *WorkloadReport){
		"recreated": func(_ *ProbeEvidence, current *WorkloadReport) { current.ClusterUID = "another" },
		"replaced":  func(_ *ProbeEvidence, current *WorkloadReport) { current.Members[0].NodeUID = "other-node-uid" },
		"upgrade":   func(_ *ProbeEvidence, current *WorkloadReport) { current.Version = "v1.38.0" },
		"same node": func(p *ProbeEvidence, _ *WorkloadReport) { p.Server = p.Client },
		"control":   func(p *ProbeEvidence, current *WorkloadReport) { p.Server = ProbeIdentity(current.Members[2]) },
		"dns":       func(p *ProbeEvidence, _ *WorkloadReport) { p.DNS = "Mismatch" },
		"expired": func(p *ProbeEvidence, _ *WorkloadReport) {
			p.StartedAt = now.Add(-time.Hour)
			p.FinishedAt = p.StartedAt
		},
		"unfinished": func(p *ProbeEvidence, _ *WorkloadReport) { p.FinishedAt = time.Time{} },
		"dirty":      func(p *ProbeEvidence, _ *WorkloadReport) { p.Cleaned = false },
		"blocked":    func(_ *ProbeEvidence, current *WorkloadReport) { current.CNIReady = false },
		"failed":     func(p *ProbeEvidence, _ *WorkloadReport) { p.Result = "AccessFailed" },
		"scaled": func(_ *ProbeEvidence, current *WorkloadReport) {
			current.Workers = 1
			current.Members = current.Members[1:]
		},
	} {
		copyOfReport, record := r, e
		copyOfReport.Members = slices.Clone(r.Members)
		mutate(&record, &copyOfReport)
		if record.Reason(copyOfReport, now, time.Minute) == ProbePassed {
			t.Fatal(name)
		}
	}
}
