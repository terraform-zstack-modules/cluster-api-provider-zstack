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

package campaign

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
)

type reconciliation struct {
	VerifiedAt           time.Time
	Audit                string
	Pending, Unexplained *int
}

type attempt struct {
	FailedClosure                                          *reconciliation
	Number                                                 int
	Target                                                 seal
	Previous, ID, Outcome, Failure, RetryFor, SourceDigest string
	From, Until                                            time.Time
	Record                                                 *round
}

// Metrics describes one reconciled attempt. Failed or blocked attempts
// have no successful timings. Their original evidence remains sealed.
type Metrics struct {
	Number                                                                   int
	Outcome, Failure, Audit                                                  string
	ManagerImport, NodeImport, ColdToReady, SubmissionToAPI, SubmissionToCNI time.Duration
	MilliCPU, MemoryBytes, DiskBytes                                         int64
	Recycled                                                                 int
}

type history struct {
	metrics         []Metrics
	seen            map[string]bool
	previous, retry string
	last            time.Time
	streak          int
}

func (h *history) fresh(values ...string) bool {
	for _, v := range values {
		if h.seen[v] || v == "" {
			return false
		}
		h.seen[v] = true
	}
	return true
}
func (h *history) add(f files, tests map[string]string, n int, p enrollment) bool {
	path := fmt.Sprintf("rounds/%06d/", n)
	b := f[path+"record.json"]
	var a attempt
	if !strictJSON(b, &a) || a.Number != n || a.Target != p.Target || a.Previous != h.previous || a.RetryFor != h.retry ||
		!times(a.From, a.Until) || !a.From.After(h.last) || !valid(a.ID, guid) || !hash(a.SourceDigest) || !h.fresh(a.ID, a.SourceDigest) {
		return false
	}
	h.previous, h.last = sha(b), a.Until
	if a.Outcome != passed {
		c := a.FailedClosure
		if c == nil || !times(a.From, c.VerifiedAt, a.Until) || !hash(c.Audit) || !h.fresh(c.Audit) ||
			!zeros(c.Pending, c.Unexplained) || !slices.Contains([]string{"Failed", "Blocked"}, a.Outcome) || a.Record != nil ||
			!slices.Contains([]string{"Isolation", "Boot", "Access", "Delivery", "Scale", "Cleanup", "Infrastructure"}, a.Failure) {
			return false
		}
		h.metrics = append(h.metrics, Metrics{Number: n, Outcome: a.Outcome, Failure: a.Failure, Audit: c.Audit})
		h.retry, h.streak = a.ID, 0
		return true
	}
	if a.FailedClosure != nil || a.Failure != "" || a.Record == nil || !a.Record.valid(p, h, a.From, a.Until) {
		return false
	}
	if !scale(f, tests, path, a.Record, p.Target, h) {
		return false
	}
	r := a.Record
	h.metrics = append(h.metrics, Metrics{Number: n, Outcome: a.Outcome, Audit: r.Deletion.DeleteAudit,
		ManagerImport: r.ManagerImport, NodeImport: r.NodeImport, ColdToReady: r.Ready.Sub(r.Cold),
		SubmissionToAPI: r.API.Sub(r.Submitted), SubmissionToCNI: r.CNI.Sub(r.Submitted),
		MilliCPU: r.Peak.MilliCPU, MemoryBytes: r.Peak.MemoryBytes, DiskBytes: r.Peak.DiskBytes, Recycled: len(r.Deletion.Recycled)})
	h.streak++
	h.retry = ""
	return true
}

type offline struct {
	Services                                                                                  []string
	CacheBase, Firewall, PullAudit, SSHAudit                                                  string
	Networks                                                                                  []string
	PublicPulls, AdditionalCache, PublicDependencies, SSHInits, ExternalCCM, ExtraTolerations *int
	BlockedProbes                                                                             int
}

func zeros(values ...*int) bool {
	for _, n := range values {
		if n == nil || *n != 0 {
			return false
		}
	}
	return true
}
func (o offline) fenced(p enrollment) bool {
	if !slices.Contains(o.Services, "DHCP") || !slices.Contains(o.Services, "Userdata") ||
		!zeros(o.PublicPulls, o.AdditionalCache, o.PublicDependencies, o.SSHInits, o.ExternalCCM, o.ExtraTolerations) ||
		o.CacheBase != p.Preload || o.BlockedProbes <= 0 || len(p.Networks) == 0 || !slices.Equal(o.Networks, p.Networks) {
		return false
	}
	for _, network := range o.Networks {
		subnet, err := netip.ParsePrefix(network)
		if err != nil || !subnet.Addr().IsPrivate() || subnet != subnet.Masked() || !inside(subnet) {
			return false
		}
	}
	return true
}
func inside(n netip.Prefix) bool {
	for _, cidr := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"} {
		allowed := netip.MustParsePrefix(cidr)
		if allowed.Contains(n.Addr()) && n.Bits() >= allowed.Bits() {
			return true
		}
	}
	return false
}

type audit struct {
	ClusterUID, EndpointSHA256, CertSHA256, Granted, Denied string
	HTTP, ForeignHTTP                                       int
	DeniedBytes                                             *int
}
type peak struct {
	At                               time.Time
	MilliCPU, MemoryBytes, DiskBytes int64
}
type pair struct {
	MachineUID, VMUUID, RootUUID, AccountUUID, VMState, RootState string
}
type closing struct {
	ClusterUID, Policy, DeleteAudit                         string
	At, Verified                                            time.Time
	Recycled                                                []pair
	Baseline, Remaining                                     map[string]string
	Expunged, Unexplained, ClusterRemaining, ProbeRemaining *int
}
type round struct {
	Offline                                                                    offline
	ManagerID, NamespaceUID, BootID, RebootID, RecoveredNamespaceUID, CloneUID string
	ManagementBytes, NodeBytes                                                 int64
	ManagerImport, NodeImport                                                  time.Duration
	Cold, Ready, Submitted, API, CNI                                           time.Time
	Bootstrap, ManagementHealth, CNIDigest                                     string
	Peak                                                                       peak
	Access                                                                     audit
	Deletion                                                                   closing
}

func (r round) valid(p enrollment, h *history, from, until time.Time) bool {
	a, d, o := r.Access, r.Deletion, r.Offline
	if !o.fenced(p) || !hash(p.Preload) || r.ManagerImport <= 0 || r.NodeImport <= 0 ||
		r.ManagementBytes != p.ManagerBytes || r.NodeBytes != p.NodeBytes || r.CNIDigest != p.CNI ||
		!times(from, r.Cold, r.Ready, r.Submitted, r.API, r.CNI, d.At, d.Verified, until) {
		return false
	}
	if !times(r.Cold, r.Peak.At, r.Ready) || r.Peak.MilliCPU <= 0 || r.Peak.MemoryBytes <= 0 || r.Peak.DiskBytes <= 0 {
		return false
	}
	for _, id := range []string{r.ManagerID, r.NamespaceUID, r.BootID, r.RebootID, r.CloneUID, a.ClusterUID} {
		if !valid(id, guid) || !h.fresh(id) {
			return false
		}
	}
	for _, v := range []string{o.Firewall, o.PullAudit, o.SSHAudit, r.Bootstrap, r.ManagementHealth, a.Granted, a.Denied, d.DeleteAudit} {
		if !hash(v) || !h.fresh(v) {
			return false
		}
	}
	return r.NamespaceUID == r.RecoveredNamespaceUID && a.HTTP == 200 && a.ForeignHTTP == 403 && zeros(a.DeniedBytes) &&
		uniqueHashes(a.EndpointSHA256, a.CertSHA256) && h.fresh(a.CertSHA256) && d.ClusterUID == a.ClusterUID && d.clean()
}

func (d closing) clean() bool {
	if d.Policy != "Delay" || len(d.Recycled) != 4 || len(d.Baseline) != 4 || len(d.Remaining) != 4 ||
		!zeros(d.Expunged, d.Unexplained, d.ClusterRemaining, d.ProbeRemaining) {
		return false
	}
	for _, k := range []string{"Frontend", "Network", "Image", "Data"} {
		if !hash(d.Baseline[k]) || d.Baseline[k] != d.Remaining[k] {
			return false
		}
	}
	return true
}

// The 9.5 verifier owns PDB transitions, eviction identity, readiness,
// three paths and the final degraded probe. Here link its actual inventories.
type stage struct{ Report cluster.WorkloadReport }

func scale(f files, tests map[string]string, path string, r *round, s seal, h *history) bool {
	var t struct{ Platform, ClusterUID, EndpointSHA256 string }
	var j struct{ Initial, Expanded, Final stage }
	if !f.verified(tests, path, "workload/scale", "TestScaleEvidence",
		path+"record.json", path+"scale.target.json", path+"scale.evidence.json") ||
		json.Unmarshal(f[path+"scale.target.json"], &t) != nil ||
		json.Unmarshal(f[path+"scale.evidence.json"], &j) != nil || t.Platform != s.Platform ||
		t.ClusterUID != r.Access.ClusterUID || t.EndpointSHA256 != r.Access.EndpointSHA256 {
		return false
	}
	a, b, c := j.Initial.Report, j.Expanded.Report, j.Final.Report
	if !times(r.CNI, a.ObservedAt, b.ObservedAt, c.ObservedAt, r.Deletion.At) || len(b.Members) != 4 {
		return false
	}
	for _, m := range b.Members {
		vm := strings.TrimPrefix(m.NodeName, "node-")
		if !valid(vm, compact) || !m.VMRunning || !m.NodeReady || !m.NodeRefVerified ||
			(!m.ControlPlane && !m.WorkerEligible) || m.ProviderID != "zstack://"+s.Platform+"/"+vm {
			return false
		}
		if !h.fresh(string(m.MachineUID), string(m.NodeUID), vm) || !recycled(m, vm, r.Deletion, s, h) {
			return false
		}
	}
	return true
}
func recycled(m cluster.MemberStatus, vm string, d closing, s seal, h *history) bool {
	for _, x := range d.Recycled {
		if x.VMUUID == vm {
			return x.AccountUUID == s.AccountUUID && x.MachineUID == string(m.MachineUID) && x.VMState == "Destroyed" &&
				x.RootState == "Deleted" && valid(x.RootUUID, compact) && h.fresh(x.RootUUID)
		}
	}
	return false
}
