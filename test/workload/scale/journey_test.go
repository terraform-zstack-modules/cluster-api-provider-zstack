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

package scale

import (
	"encoding/hex"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	strict "sigs.k8s.io/json"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/templates/addons/cni"
)

// Protected acceptance inputs. Never log records or accept tenant assertions.
type stage struct {
	Pool           delivery.PoolStatus
	Report         cluster.WorkloadReport
	Probe          cluster.ProbeEvidence
	EndpointSHA256 string
}

type eviction struct {
	MachineUID, NodeUID, PodUID, BudgetUID types.UID
	AcceptedAt                             time.Time
}

type journey struct {
	BudgetUID, DeniedPodUID                             types.UID
	Evictions                                           []eviction
	Initial, Expanded, Final                            stage
	Blocked                                             delivery.PoolStatus
	DeniedAt, CheckedAt, ReleasedAt, RetiredAt          time.Time
	Running, Recycled                                   []string // providerIDs from independent, project-scoped reads
	EgressFenced, NeverPull, NoPublicPulls, PDBRestored bool
}

func (s stage) valid(n int) bool {
	p, r, e := s.Pool, s.Report, s.Probe
	w := p.Workers
	if p.Phase != "Converged" || len(p.Deleting) != 0 || w.Generation <= 0 ||
		w.ObservedGeneration == nil || *w.ObservedGeneration != w.Generation ||
		w.Desired != int64(n) || w.Actual == nil || *w.Actual != w.Desired || p.Ready == nil || int(*p.Ready) != n {
		return false
	}
	want := cluster.ProbePassed
	if n == 1 {
		want = cluster.ProbeDegraded
	}
	return p.ClusterUID == r.ClusterUID && p.ResourceVersion != "" && r.Workers == n && r.Version != "" &&
		!p.ObservedAt.IsZero() && !e.StartedAt.Before(p.ObservedAt) && e.StartedAt.Before(e.FinishedAt) &&
		!r.ObservedAt.Before(e.FinishedAt) && e.Reason(r, r.ObservedAt, time.Minute) == want
}

func (j journey) sameTarget() bool {
	a := j.Initial
	_, err := hex.DecodeString(a.EndpointSHA256)
	if err != nil || a.Pool.PoolUID == "" || a.Pool.Pool == "" || len(a.EndpointSHA256) != 64 {
		return false
	}
	for _, p := range []delivery.PoolStatus{j.Expanded.Pool, j.Blocked, j.Final.Pool} {
		if p.PoolUID != a.Pool.PoolUID || p.Pool != a.Pool.Pool || p.ClusterUID != a.Pool.ClusterUID {
			return false
		}
	}
	for _, s := range []stage{j.Expanded, j.Final} {
		if s.EndpointSHA256 != a.EndpointSHA256 || s.Report.Version != a.Report.Version || s.Probe.Round == a.Probe.Round {
			return false
		}
	}
	return j.Expanded.Probe.Round != j.Final.Probe.Round
}

func (j journey) timeline() bool {
	a, b, c := j.Initial, j.Expanded, j.Final
	d := j.Blocked
	if d.ResourceVersion == "" || d.Workers.ObservedGeneration == nil ||
		*d.Workers.ObservedGeneration != d.Workers.Generation {
		return false
	}
	if a.Pool.Workers.Generation >= b.Pool.Workers.Generation || b.Pool.Workers.Generation >= d.Workers.Generation ||
		d.Workers.Generation != c.Pool.Workers.Generation || d.Workers.Desired != 1 || d.Phase != "DrainBlocked" {
		return false
	}
	times := []time.Time{a.Report.ObservedAt, b.Pool.ObservedAt, b.Report.ObservedAt, j.DeniedAt,
		d.ObservedAt, j.CheckedAt, j.ReleasedAt, j.RetiredAt, c.Pool.ObservedAt}
	for i := 1; i < len(times); i++ {
		if !times[i-1].Before(times[i]) {
			return false
		}
	}
	return true
}

func (j journey) inventory() bool {
	all := j.Expanded.Report.Members
	for _, s := range []stage{j.Initial, j.Final} {
		for _, m := range s.Report.Members {
			if !slices.Contains(all, m) {
				return false
			}
		}
	}
	leaving := map[types.UID]cluster.MemberStatus{}
	for _, m := range all {
		if !slices.Contains(j.Final.Report.Members, m) {
			if m.ControlPlane || !slices.Contains(j.Recycled, m.ProviderID) {
				return false
			}
			leaving[m.MachineUID] = m
		}
	}
	if len(leaving) != 2 || len(j.Recycled) != 2 || len(j.Running) != len(all) {
		return false
	}
	for _, m := range all {
		if !slices.Contains(j.Running, m.ProviderID) {
			return false
		}
	}
	return j.evictions(leaving)
}

func (j journey) evictions(leaving map[types.UID]cluster.MemberStatus) bool {
	if len(j.Evictions) != 2 || j.BudgetUID == "" || j.DeniedPodUID == "" {
		return false
	}
	pods := map[types.UID]types.UID{}
	for _, e := range j.Evictions {
		m, ok := leaving[e.MachineUID]
		if !ok || e.NodeUID != m.NodeUID || e.PodUID == "" || e.BudgetUID != j.BudgetUID ||
			!e.AcceptedAt.After(j.ReleasedAt) || !e.AcceptedAt.Before(j.RetiredAt) {
			return false
		}
		pods[e.MachineUID] = e.PodUID
	}
	if len(pods) != 2 || j.Evictions[0].PodUID == j.Evictions[1].PodUID {
		return false
	}
	protected := false
	for _, d := range j.Blocked.Deleting {
		m, ok := leaving[d.MachineUID]
		if !ok || d.Machine != m.MachineName {
			return false
		}
		delete(leaving, d.MachineUID)
		if d.Reason == "PodDisruptionBudgetBlocked" && d.Action != "" && pods[d.MachineUID] == j.DeniedPodUID {
			protected = true
		}
	}
	return protected
}

func (j journey) valid() bool {
	return j.EgressFenced && j.NeverPull && j.NoPublicPulls && j.PDBRestored && j.sameTarget() &&
		j.Initial.valid(2) && j.Expanded.valid(3) && j.Final.valid(1) && j.timeline() && j.inventory()
}

// scaleTarget is supplied by the trusted operator before the run. It must
// never be inferred from the journey being checked.
type scaleTarget struct {
	Platform                      contracts.Platform
	ClusterUID, PoolUID           types.UID
	Pool, EndpointSHA256, Version string
	InitialProviderIDs            []string
}

var objectUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func validUID(uid types.UID) bool {
	return objectUID.MatchString(string(uid)) && uid != "00000000-0000-0000-0000-000000000000"
}

// valid() ties every stage, probe, Running and Recycled to the expanded
// inventory. Check its canonical identities, including the newly added VM.
func (target scaleTarget) accepts(j journey) bool {
	if !j.valid() || !validUID(target.ClusterUID) || !validUID(target.PoolUID) || target.ClusterUID == target.PoolUID ||
		target.Version != cni.Version || len(validation.IsDNS1123Subdomain(target.Pool)) != 0 ||
		target.EndpointSHA256 != strings.ToLower(target.EndpointSHA256) || target.EndpointSHA256 == strings.Repeat("0", 64) {
		return false
	}
	a := j.Initial
	if a.Pool.ClusterUID != target.ClusterUID || a.Pool.PoolUID != target.PoolUID || a.Pool.Pool != target.Pool ||
		a.EndpointSHA256 != target.EndpointSHA256 || a.Report.Version != target.Version ||
		len(target.InitialProviderIDs) != len(a.Report.Members) {
		return false
	}
	for _, m := range a.Report.Members {
		if !slices.Contains(target.InitialProviderIDs, m.ProviderID) {
			return false
		}
	}
	if !validUID(j.BudgetUID) || !validUID(j.DeniedPodUID) {
		return false
	}
	for _, e := range j.Evictions {
		if !validUID(e.PodUID) {
			return false
		}
	}
	for _, m := range j.Expanded.Report.Members {
		vm, ok := strings.CutPrefix(m.NodeName, "node-")
		binding := contracts.Binding{Scope: contracts.Scope{Platform: target.Platform}, VMUUID: vm}
		if !ok || vm == strings.Repeat("0", 32) || m.ProviderID == "" ||
			!validUID(m.MachineUID) || !validUID(m.NodeUID) || identity.ProviderID(binding) != m.ProviderID {
			return false
		}
	}
	return true
}

func checkScaleEvidence(targetJSON, journeyJSON []byte) bool {
	var target scaleTarget
	if issues, err := strict.UnmarshalStrict(targetJSON, &target); err != nil || len(issues) != 0 {
		return false
	}
	var j journey
	issues, err := strict.UnmarshalStrict(journeyJSON, &j)
	return err == nil && len(issues) == 0 && target.accepts(j)
}

func TestScaleEvidence(t *testing.T) {
	path, hasEvidence := os.LookupEnv("CAPZ_SCALE_EVIDENCE")
	targetPath, hasTarget := os.LookupEnv("CAPZ_SCALE_TARGET")
	if !hasEvidence && !hasTarget {
		t.Skip("protected target and offline scale evidence required")
	}
	target, err := os.ReadFile(targetPath)
	if err != nil {
		t.Fatal("independent scale target unavailable")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("scale evidence unavailable")
	}
	if !checkScaleEvidence(target, data) {
		t.Fatal("invalid or mismatched offline scale journey")
	}
}
