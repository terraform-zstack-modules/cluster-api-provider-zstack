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

package faults

import (
	"encoding/json"
	"os"
	"slices"
	"testing"
	"time"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

const (
	vmDestroyed             = "Destroyed"
	rootDeleted             = "Deleted"
	noBillingService        = "NoBillingService"
	stepRecycled            = "Recycled"
	stepRestartAfterDestroy = "RestartAfterDestroy"
	stepRestartAfterDetach  = "RestartAfterDetach"
	stepWrongProjectDenied  = "WrongProjectDenied"
	stepDenied              = "Denied"
	cancelSchema            = "capz-cancel/v1"
	delayed                 = "Delay"
	cancelMode              = "Cancel"
)

// Protected fingerprints include ownership and content, excluding counters,
// timestamps and the one explicitly delegated backend membership.
type retained struct {
	Data, Frontend, Network, Image string
	Peer                           instance
}

type cancelSlot struct {
	DestroyJob                                          string
	Environment                                         environment
	Original                                            intent
	Before                                              retained
	WrongAccount, WrongProject, CredentialUID, MemberID string
}

type cancellation struct {
	Schema, CandidateSHA256 string
	Targets                 []cancelSlot
}

type cancelLog struct {
	Schema, TargetSHA256 string
	Results              []cancelResult
}

type effects struct {
	Create, Detach, Destroy, LateRecreate, DeniedWrites, ForeignWrites, Expunge, Unexplained *uint
	DestroyJob                                                                               string
}

type checkpoint struct {
	Kind                         string
	At                           time.Time
	PodUID, Reason, SourceDigest string
}

type authCheck struct {
	Account, Actor, Version, Session, Audit string
	HTTP                                    int
}

// Sessions and audits are domain-separated fingerprints. Require independent
// responses, even if the controller only reported an unavailable session.
func (s cancelSlot) authorization(r cancelResult, ids identities) bool {
	old, bad, fresh := r.Revoked, r.Foreign, r.Restored
	e := s.Environment
	for _, q := range []authCheck{old, bad, fresh} {
		if !validID(q.Audit, digest) || !validID(q.Session, digest) || !ids.add(q.Audit, q.Session) {
			return false
		}
	}
	return old.Account == e.AccountUUID && old.Actor == e.ActorUUID && old.Version == r.OriginalVersion &&
		(old.HTTP == 401 || old.HTTP == 403) &&
		bad.Account == s.WrongAccount && validID(bad.Actor, compact) && bad.Actor != e.ActorUUID &&
		bad.Version == r.WrongVersion && bad.HTTP == 403 &&
		fresh.Actor == e.ActorUUID && fresh.Account == e.AccountUUID && fresh.Version == r.RestoredVersion &&
		fresh.HTTP == 200
}

type cancelResult struct {
	Revoked, Foreign, Restored                                    authCheck
	Environment                                                   environment
	Recovered                                                     intent
	After                                                         retained
	Late                                                          instance
	Cleanup                                                       retirement
	Policy, Billing, PolicyDigest                                 string
	JobUUID, RetireID, MemberID                                   string
	WrongAccount, WrongProject, CredentialUID                     string
	OriginalVersion, WrongVersion, RestoredVersion                string
	FinalizerHeld, DeliveryRevoked, RootDedicated, TrustWithdrawn bool
	Gateway, Platform                                             effects
	Events                                                        []checkpoint
}

func (e effects) consistent(job string) bool {
	for _, n := range []*uint{e.Create, e.Detach, e.Destroy} {
		if n == nil || *n != 1 {
			return false
		}
	}
	for _, n := range []*uint{e.LateRecreate, e.DeniedWrites, e.ForeignWrites, e.Expunge, e.Unexplained} {
		if n == nil || *n != 0 {
			return false
		}
	}
	return e.DestroyJob == job
}

func (s cancelSlot) valid(platform c.Platform, ids identities) bool {
	e, i, p := s.Environment, s.Original, s.Before.Peer
	if !e.valid(platform) || !i.valid(cancelMode, ids) || !validID(s.CredentialUID, guid) ||
		!key.MatchString(s.WrongProject) || s.WrongProject == e.Scope.Project ||
		!validID(s.WrongAccount, compact) || !validID(s.MemberID, digest) ||
		!ids.add(e.ClusterUID, e.ManagementUID, e.ActorUUID, e.AccountUUID, s.WrongAccount, s.CredentialUID, s.MemberID) {
		return false
	}
	if p.AccountUUID != e.AccountUUID || p.Name != i.Name || p.State != "Stopped" ||
		!validID(p.VMUUID, compact) || !validID(p.OwnerUID, guid) || !validID(p.RootUUID, compact) ||
		!ids.add(p.VMUUID, p.OwnerUID, p.RootUUID) {
		return false
	}
	for _, fp := range []string{s.Before.Data, s.Before.Frontend, s.Before.Network, s.Before.Image} {
		if !validID(fp, digest) || !ids.add(fp) {
			return false
		}
	}
	return true
}

// Gate the create reply, not the Kubernetes DELETE. Interrupt after the
// owned member is removed and again after the destroy API accepts the job.
var cancelSteps = []string{
	"Claimed", "Accepted", "DeleteRequested", "Pending", "LateObserved", "MemberRegistered",
	"Revoked", stepDenied, "Switched", stepWrongProjectDenied, "Rotated", "Authorized",
	"Detached", stepRestartAfterDetach, "MemberAbsent", "DeliveryStopped", "RetireClaimed",
	"DestroyAccepted", stepRestartAfterDestroy, "InventoryRead", stepRecycled, "Finalized", "Reconciled",
}

func (r cancelResult) ordered(ids identities) bool {
	if len(r.Events) != len(cancelSteps) {
		return false
	}
	var prev time.Time
	var pod string
	for j, step := range cancelSteps {
		x := r.Events[j]
		if x.Kind != step || !later(x.At, prev) || !validID(x.SourceDigest, digest) || !ids.add(x.SourceDigest) {
			return false
		}
		expected := ""
		switch step {
		case "Claimed", stepRestartAfterDetach, stepRestartAfterDestroy:
			if !validID(x.PodUID, guid) || !ids.add(x.PodUID) {
				return false
			}
			pod = x.PodUID
		case stepDenied, stepWrongProjectDenied:
			if x.Reason != vm.RetireDenied && x.Reason != "RetirementSessionUnavailable" && x.Reason != vm.CleanupUnverified {
				return false
			}
			expected = x.Reason
		case stepRecycled:
			if x.At != r.Cleanup.At {
				return false
			}
		}
		if x.Reason != expected || x.PodUID != pod {
			return false
		}
		prev = x.At
	}
	return true
}

func (s cancelSlot) matches(r cancelResult, ids identities) bool {
	i, e := s.Original, s.Environment
	if r.Environment != e || r.Recovered != i || r.After != s.Before || r.MemberID != s.MemberID ||
		r.WrongAccount != s.WrongAccount || r.WrongProject != s.WrongProject || r.CredentialUID != s.CredentialUID ||
		!r.FinalizerHeld || !r.DeliveryRevoked || !r.RootDedicated || !r.TrustWithdrawn {
		return false
	}
	for _, v := range []string{r.OriginalVersion, r.WrongVersion, r.RestoredVersion} {
		if !validID(v, digest) || !ids.add(v) {
			return false
		}
	}
	return s.authorization(r, ids) && s.retired(r, ids)
}

func (s cancelSlot) retired(r cancelResult, ids identities) bool {
	i, e := s.Original, s.Environment
	if r.Late != (instance{i.VMUUID, r.Late.RootUUID, e.AccountUUID, i.Name, i.MachineUID, running}) ||
		!validID(r.Late.RootUUID, compact) || !ids.add(r.Late.RootUUID) {
		return false
	}
	if r.Policy != delayed || !validID(r.PolicyDigest, digest) || !ids.add(r.PolicyDigest) ||
		(r.Billing != "RetainedBillable" && r.Billing != "RetainedUnbilled" && r.Billing != noBillingService) {
		return false
	}
	if r.Cleanup != (retirement{r.Cleanup.At, i.VMUUID, r.Late.RootUUID, i.MachineUID, vmDestroyed, rootDeleted}) {
		return false
	}
	op := vm.RetireOperation(c.Operation{ID: i.CreateID})
	return r.RetireID == op.ID && r.JobUUID == i.CreateID && validID(s.DestroyJob, compact) &&
		s.DestroyJob == r.Platform.DestroyJob &&
		ids.add(r.Platform.DestroyJob) && r.Gateway.consistent(r.Platform.DestroyJob) &&
		r.Platform.consistent(r.Platform.DestroyJob) && r.ordered(ids)
}

func checkCancel(t cancellation, r cancelLog, schema, pin string) bool {
	if t.Schema != schema || r.Schema != schema || !validID(pin, digest) || r.TargetSHA256 != pin ||
		!validID(t.CandidateSHA256, digest) ||
		len(t.Targets) != 2 || len(r.Results) != 2 ||
		t.Targets[0].Environment.Scope.ConnectionID == t.Targets[1].Environment.Scope.ConnectionID {
		return false
	}
	ids := identities{}
	for j, p := range []c.Platform{c.Cloud, c.ZSvirt} {
		s := t.Targets[j]
		if !s.valid(p, ids) || !s.matches(r.Results[j], ids) {
			return false
		}
	}
	return true
}

func TestCancelEvidence(t *testing.T) {
	vars := make([]string, 0, 5)
	configured := false
	for _, k := range []string{"TARGET", "TARGET_SHA256", "EVIDENCE", "INDEX", "INDEX_SHA256"} {
		v, set := os.LookupEnv("CAPZ_CANCEL_" + k)
		configured = configured || set
		vars = append(vars, v)
	}
	if !configured {
		t.Skip("live cancellation and retention evidence required")
	}
	raw := privateFile(vars[0])
	var plan cancellation
	var log cancelLog
	if checksum(raw) != vars[1] || !decode(raw, &plan) || !decode(privateFile(vars[2]), &log) ||
		!checkCancel(plan, log, cancelSchema, vars[1]) {
		t.Fatal("untrusted or incomplete cancellation evidence")
	}
	approved := campaign{CandidateSHA256: plan.CandidateSHA256}
	for _, s := range plan.Targets {
		approved.Targets = append(approved.Targets, target{Environment: s.Environment})
	}
	if !indexMatches(approved, vars[3], vars[4]) {
		t.Fatal("candidate mismatch")
	}
}

func sampleCancel() (cancellation, cancelLog) {
	base, _ := syntheticPair()
	plan := cancellation{Schema: synthetic, CandidateSHA256: base.CandidateSHA256}
	log := cancelLog{Schema: synthetic}
	for j, t := range base.Targets {
		i := t.Slots[0]
		i.Scenario = cancelMode
		fp := func(n int) string { return checksum([]byte{byte(j), byte(n)}) }
		u := func(n int) string { return "eeeeeeee-bbbb-4444-8888-" + fp(n)[:12] }
		peer := t.Guard
		peer.Name = i.Name
		peer.State = "Stopped"
		s := cancelSlot{fp(8)[:32], t.Environment, i, retained{fp(1), fp(2), fp(3), fp(4), peer},
			fp(5)[:32], "other", u(6), fp(7)}
		plan.Targets = append(plan.Targets, s)
		counts := func() effects {
			return effects{new(uint(1)), new(uint(1)), new(uint(1)), new(uint), new(uint), new(uint), new(uint), new(uint),
				fp(8)[:32]}
		}
		r := cancelResult{Environment: s.Environment, Recovered: i, After: s.Before,
			Late:   instance{i.VMUUID, fp(9)[:32], s.Environment.AccountUUID, i.Name, i.MachineUID, running},
			Policy: delayed, Billing: noBillingService, PolicyDigest: fp(10), JobUUID: i.CreateID,
			RetireID: "retire-" + i.CreateID,
			MemberID: s.MemberID, WrongAccount: s.WrongAccount, WrongProject: s.WrongProject, CredentialUID: s.CredentialUID,
			OriginalVersion: fp(11), WrongVersion: fp(12), RestoredVersion: fp(13),
			FinalizerHeld: true, DeliveryRevoked: true, RootDedicated: true, TrustWithdrawn: true,
			Gateway: counts(), Platform: counts()}
		r.Revoked = authCheck{t.Environment.AccountUUID, t.Environment.ActorUUID, r.OriginalVersion, fp(50), fp(51), 401}
		r.Foreign = authCheck{s.WrongAccount, fp(52)[:32], r.WrongVersion, fp(53), fp(54), 403}
		r.Restored = authCheck{t.Environment.AccountUUID, t.Environment.ActorUUID, r.RestoredVersion, fp(55), fp(56), 200}
		pod := u(14)
		for k, step := range cancelSteps {
			at := time.Unix(int64(k+1), 0).UTC()
			x := checkpoint{Kind: step, At: at, SourceDigest: fp(80 + k)}
			switch step {
			case stepRestartAfterDetach, stepRestartAfterDestroy:
				pod = u(15 + k)
			case stepDenied, stepWrongProjectDenied:
				x.Reason = vm.RetireDenied
			case stepRecycled:
				r.Cleanup = retirement{at, i.VMUUID, r.Late.RootUUID, i.MachineUID, vmDestroyed, rootDeleted}
			}
			x.PodUID = pod
			r.Events = append(r.Events, x)
		}
		log.Results = append(log.Results, r)
	}
	b, _ := json.Marshal(plan)
	log.TargetSHA256 = checksum(b)
	return plan, log
}

func TestCancelProtocol(t *testing.T) {
	x, y := sampleCancel()
	if !checkCancel(x, y, synthetic, y.TargetSHA256) || checkCancel(x, y, cancelSchema, y.TargetSHA256) {
		t.Fatal("schema gate")
	}
	for name, mutate := range map[string]func(*cancelResult){
		"wrong correlated job": func(r *cancelResult) {
			r.Gateway.DestroyJob = "aabbccddeeff00889911223344556677"
			r.Platform.DestroyJob = r.Gateway.DestroyJob
		},
		"timeout only": func(r *cancelResult) {
			r.Events[9].Reason = "RetirementSessionUnavailable"
			r.Foreign = authCheck{}
		},
		"wrong project unavailable": func(r *cancelResult) { r.Foreign.HTTP = 503 },
		"old session live":          func(r *cancelResult) { r.Revoked.HTTP = 200 },
		"session reuse":             func(r *cancelResult) { r.Restored.Session = r.Revoked.Session },
		"actor changed":             func(r *cancelResult) { r.Restored.Actor = r.Foreign.Actor },
		"duplicate source":          func(r *cancelResult) { r.Events[0].SourceDigest = r.Events[1].SourceDigest },
		"early release":             func(r *cancelResult) { r.FinalizerHeld = false },
		"owner":                     func(r *cancelResult) { r.Late.OwnerUID = r.After.Peer.OwnerUID },
		"different intent":          func(r *cancelResult) { r.Recovered.CreateID = r.JobUUID + "0" },
		"duplicate":                 func(r *cancelResult) { *r.Platform.Create = 2 },
		"wrong scope":               func(r *cancelResult) { r.WrongAccount = r.Environment.AccountUUID },
		"wrong reason":              func(r *cancelResult) { r.Events[9].Reason = "Ready" },
		"unchanged credential":      func(r *cancelResult) { r.RestoredVersion = r.OriginalVersion },
		"retry":                     func(r *cancelResult) { *r.Gateway.Destroy = 2 },
		"double detach":             func(r *cancelResult) { *r.Platform.Detach = 2 },
		"unauthorized":              func(r *cancelResult) { *r.Platform.DeniedWrites = 1 },
		"foreign":                   func(r *cancelResult) { *r.Gateway.ForeignWrites = 1 },
		"lost job":                  func(r *cancelResult) { r.Platform.DestroyJob = r.JobUUID },
		"wrong root":                func(r *cancelResult) { r.Cleanup.RootUUID = r.After.Peer.RootUUID },
		"retained data":             func(r *cancelResult) { r.After.Data = r.After.Network },
		"peer drift":                func(r *cancelResult) { r.After.Peer.State = running },
		"missed restart":            func(r *cancelResult) { r.Events[18].PodUID = r.Events[17].PodUID },
		"unordered":                 func(r *cancelResult) { r.Events[1].At = r.Events[2].At },
		"missing inventory":         func(r *cancelResult) { r.Events = slices.Delete(r.Events, 19, 20) },
		"omitted count":             func(r *cancelResult) { r.Platform.Unexplained = nil },
		"unknown billing":           func(r *cancelResult) { r.Billing = "Unknown" },
		"expunge":                   func(r *cancelResult) { *r.Gateway.Expunge = 1 },
		"not fenced":                func(r *cancelResult) { r.TrustWithdrawn = false },
		"same member":               func(r *cancelResult) { r.MemberID = r.After.Frontend },
	} {
		t.Run(name, func(t *testing.T) {
			plan, log := sampleCancel()
			mutate(&log.Results[1])
			if checkCancel(plan, log, synthetic, log.TargetSHA256) {
				t.Fatal("bad record passed")
			}
		})
	}
}
