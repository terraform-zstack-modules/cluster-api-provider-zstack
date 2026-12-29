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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"k8s.io/apimachinery/pkg/types"
)

const (
	ProbePassed   = "Passed"
	ProbeDegraded = "SingleWorker"
	ProbeChanged  = "TopologyChanged"
	ProbeMismatch = "ResponseMismatch"
)

// ProbeEvidence belongs in the protected acceptance ledger. Never trust a
// tenant-supplied record, or select the latest success instead of the latest round.
type ProbeEvidence struct {
	ClusterUID             types.UID
	Version, Round, Result string
	StartedAt, FinishedAt  time.Time
	Cleaned                bool
	Members                []string
	Client, Server         string
	PodIP, ClusterIP, DNS  string
}

// ProbeIdentity binds each actual placement without exporting infrastructure IDs.
func ProbeIdentity(m MemberStatus) string {
	data, _ := json.Marshal([]any{m.MachineName, m.MachineUID, m.NodeName, m.NodeUID, m.ProviderID, m.ControlPlane})
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func (r WorkloadReport) ProbeMembers() []string {
	if !r.CanProbe() {
		return nil
	}
	ids := make([]string, 0, len(r.Members))
	seen := map[string]bool{}
	workers := 0
	for _, m := range r.Members {
		if !m.VMRunning || !m.NodeRefVerified || !m.NodeReady || m.ControlPlane == m.WorkerEligible {
			return nil
		}
		for i, key := range []string{m.NodeName, string(m.NodeUID), m.ProviderID, m.MachineName, string(m.MachineUID)} {
			k := fmt.Sprintf("%d/%s", i, key)
			if key == "" || seen[k] {
				return nil
			}
			seen[k] = true
		}
		if m.WorkerEligible {
			workers++
		}
		ids = append(ids, ProbeIdentity(m))
	}
	if workers != r.Workers {
		return nil
	}
	slices.Sort(ids)
	return ids
}

// Reason is read-only. The caller supplies a newly observed report, the latest
// trusted record (including failed attempts), and its own freshness policy.
func (e ProbeEvidence) Reason(r WorkloadReport, now time.Time, maxAge time.Duration) string {
	if e.Round == "" {
		return "ProbeMissing"
	}
	if e.FinishedAt.IsZero() {
		return "ProbeIncomplete"
	}
	if e.StartedAt.IsZero() || e.StartedAt.After(e.FinishedAt) || e.FinishedAt.After(now) || maxAge <= 0 ||
		now.Sub(e.FinishedAt) > maxAge || r.ObservedAt.After(now) || now.Sub(r.ObservedAt) > maxAge {
		return "ProbeExpired"
	}
	if !e.Cleaned {
		return "CleanupUnconfirmed"
	}
	if e.Result != ProbePassed && e.Result != ProbeDegraded {
		return "ProbeFailed"
	}
	members := r.ProbeMembers()
	if len(members) == 0 || e.ClusterUID != r.ClusterUID || e.Version != r.Version || !slices.Equal(members, e.Members) {
		return ProbeChanged
	}
	if (r.Workers == 1) != (e.Result == ProbeDegraded) {
		return ProbeChanged
	}
	return e.assess(r)
}

func (e ProbeEvidence) assess(r WorkloadReport) string {
	client, server := false, false
	for _, m := range r.Members {
		if m.WorkerEligible {
			key := ProbeIdentity(m)
			client = client || e.Client == key
			server = server || e.Server == key
		}
	}
	if !client || !server || (e.Client == e.Server) != (r.Workers == 1) {
		return "InvalidPlacement"
	}
	marker := "capz-" + e.Round
	if _, err := hex.DecodeString(e.Round); err != nil || len(e.Round) != 32 || e.PodIP != marker || e.ClusterIP != marker || e.DNS != marker {
		return ProbeMismatch
	}
	return e.Result
}
