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

// Package grants replays de-identified dual-site records. It never opens a
// gateway session, reads a key or dispatches a platform operation.
package grants

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	strict "sigs.k8s.io/json"
)

type target struct {
	Platform, AccountType, Version                                               string
	Start, End                                                                   time.Time
	Connection, Project, Account, Actor, Foreign, Issuer, Request, VM, Operation string
}
type event struct {
	Sequence                                                         int
	At                                                               time.Time
	Step, Actor, Request, VM, Operation, Lease, Controller, Revision string
	GatewayAudit, DispatchAudit, ExitReadback, Result                string
	UpstreamWrites, RemainingSessions                                *int
}
type report struct {
	TargetSHA256, Clock, GatewayInventory, CAPZSessions, Recovery string
	Events                                                        []event
	Scans                                                         map[string]scan
	Residual, Unexplained                                         *int
}
type scan struct {
	Source           string
	PositiveControls int
	Matches          *int
}

const (
	crossTenant = "CrossProject"
	lost        = "LostActivation"
	pass        = "Allowed"
	denied      = "Denied"
	subUser     = "SubUser"
	normal      = "Normal"
)

var surfaces = [...]string{
	"ManagerStatus", "ManagerLogs", "ManagerEvents", "ManagerAudit",
	"GatewayStatus", "GatewayLogs", "GatewayEvents", "GatewayAudit",
}

type stage struct {
	name, result string
	writes       int
	// Reused lease must match this phase (one-based), zero denotes a fresh session.
	prior int
}

// Track CAPZ-issued leases and adapter dispatches, including local denials.
// Each allowed loan must also have its own post-logout readback.
var stages = []stage{
	{"Catalog", pass, 0, 0},
	{"CatalogWrite", denied, 0, 1},
	{"MissingUID", denied, 0, 0},
	{"NoCapability", denied, 0, 0},
	{"ExpiredLogProof", denied, 0, 0},
	{crossTenant, denied, 0, 0},
	{"Create", pass, 1, 0},
	{"Replay", denied, 0, 7},
	{"RotatedRead", pass, 0, 0},
	{"OldCredential", denied, 0, 7},
	{lost, "Unknown", 0, 0},
	{"RestartRecovery", "Revoked", 0, 11},
	{"OriginalRead", pass, 0, 0},
	{"ReadCannotClean", denied, 0, 13},
	{"Cleanup", pass, 1, 0},
	{"RevokedSession", denied, 0, 15},
	{"NoSessions", "Confirmed", 0, 0},
}

func sum(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }
func valid(s string) bool {
	_, err := hex.DecodeString(s)
	return len(s) == 64 && err == nil && strings.ToLower(s) == s && strings.Trim(s, "0") != ""
}

type history map[string]bool

func (h history) add(fields ...string) bool {
	for _, v := range fields {
		if !valid(v) || h[v] {
			return false
		}
		h[v] = true
	}
	return true
}
func zero(n *int) bool { return n != nil && *n == 0 }

func (h history) check(p target, r report, platform, kind string) bool {
	if p.Platform != platform || p.AccountType != kind || strings.TrimSpace(p.Version) == "" ||
		p.Start.IsZero() || !p.Start.Before(p.End) ||
		!h.add(p.Connection, p.Project, p.Account, p.Foreign, p.Issuer, p.Request, p.VM, p.Operation) ||
		!h.add(r.Clock, r.GatewayInventory, r.CAPZSessions, r.Recovery) || !zero(r.Residual) || !zero(r.Unexplained) {
		return false
	}
	if kind == normal && p.Actor != p.Account || kind == subUser && !h.add(p.Actor) {
		return false
	}
	raw, err := json.Marshal(p)
	if err != nil || sum(raw) != r.TargetSHA256 || len(r.Scans) != len(surfaces) || len(r.Events) != len(stages) {
		return false
	}
	for _, k := range surfaces {
		s := r.Scans[k]
		if !h.add(s.Source) || s.PositiveControls < 1 || !zero(s.Matches) {
			return false
		}
	}
	return h.trace(p, r.Events)
}

func (h history) trace(p target, events []event) bool {
	last := p.Start
	for i, s := range stages {
		e := events[i]
		if e.Step != s.name || e.Sequence != i+1 || e.Result != s.result || !e.At.After(last) || !e.At.Before(p.End) ||
			e.Request != p.Request || e.Operation != p.Operation || e.VM != p.VM ||
			e.UpstreamWrites == nil || *e.UpstreamWrites != s.writes ||
			(s.name != lost && !zero(e.RemainingSessions)) || (s.name == lost && e.RemainingSessions != nil) ||
			!h.add(e.GatewayAudit, e.DispatchAudit) {
			return false
		}
		actor := p.Actor
		if s.result == pass {
			if !h.add(e.ExitReadback) {
				return false
			}
		} else if e.ExitReadback != "" {
			return false
		}
		if s.name == crossTenant {
			actor = p.Foreign
		}
		if e.Actor != actor {
			return false
		}
		if s.prior == 0 {
			if !h.add(e.Lease) {
				return false
			}
		} else if e.Lease != events[s.prior-1].Lease {
			return false
		}
		last = e.At
	}
	return h.generations(events)
}

func (h history) generations(events []event) bool {
	before, after := events[0], events[8]
	recovered := events[11]
	if !h.add(before.Controller, recovered.Controller, before.Revision, after.Revision) {
		return false
	}
	for i, e := range events {
		controller, revision := before.Controller, before.Revision
		if i >= 11 {
			controller = recovered.Controller
		}
		if i >= 8 && i != 9 {
			revision = after.Revision
		}
		if e.Controller != controller || e.Revision != revision {
			return false
		}
	}
	return true
}

func load(path, pin string, out any) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() <= 0 || info.Size() > 1<<20 {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil || sum(data) != pin {
		return false
	}
	problems, err := strict.UnmarshalStrict(data, out)
	return err == nil && len(problems) == 0
}

func TestGatewayEvidence(t *testing.T) {
	dir, d := os.LookupEnv("CAPZ_GRANT_DIR")
	targets, a := os.LookupEnv("CAPZ_GRANT_TARGET_SHA256")
	evidence, b := os.LookupEnv("CAPZ_GRANT_EVIDENCE_SHA256")
	if !d && !a && !b {
		t.Skip("no independent site evidence configured")
	}
	info, err := os.Lstat(dir)
	if err != nil || !filepath.IsAbs(dir) || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		t.Fatal("private directory required")
	}
	var plans []target
	var reports []report
	if !load(filepath.Join(dir, "targets.json"), targets, &plans) ||
		!load(filepath.Join(dir, "reports.json"), evidence, &reports) ||
		len(plans) != 2 || len(reports) != 2 {
		t.Fatal("missing or unpinned records")
	}
	seen := history{}
	for i, platform := range []string{"cloud", "zsvirt"} {
		t.Run(platform, func(t *testing.T) {
			if !seen.check(plans[i], reports[i], platform, []string{subUser, normal}[i]) {
				t.Fatal("gateway evidence rejected")
			}
		})
	}
}

func fixture(site, kind string) (target, report) {
	n := 0
	next := func() string { n++; return sum([]byte(fmt.Sprintf("%s-%d", site, n))) }
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	p := target{Platform: site, AccountType: kind, Version: "1.2.3", Start: start, End: start.Add(time.Hour),
		Connection: next(), Project: next(), Account: next(), Actor: next(), Foreign: next(),
		Issuer: next(), Request: next(), VM: next(), Operation: next()}
	if kind == normal {
		p.Actor = p.Account
	}
	raw, _ := json.Marshal(p)
	r := report{TargetSHA256: sum(raw), Clock: next(), GatewayInventory: next(), CAPZSessions: next(),
		Recovery: next(),
		Scans:    map[string]scan{}, Residual: new(int), Unexplained: new(int)}
	for _, name := range surfaces {
		r.Scans[name] = scan{next(), 1, new(int)}
	}
	controller, revision := next(), next()
	for i, s := range stages {
		if i == 8 {
			revision = next()
		}
		if i == 11 {
			controller = next()
		}
		e := event{Sequence: i + 1, At: p.Start.Add(time.Duration(i+1) * time.Minute), Step: s.name,
			Result: s.result, Actor: p.Actor,
			Request: p.Request, VM: p.VM, Operation: p.Operation, Lease: next(), Controller: controller, Revision: revision,
			GatewayAudit: next(), DispatchAudit: next(), UpstreamWrites: new(int), RemainingSessions: new(int)}
		if s.result == pass {
			e.ExitReadback = next()
		}
		if s.name == crossTenant {
			e.Actor = p.Foreign
		}
		if i == 9 {
			e.Revision = r.Events[0].Revision
		}
		if s.prior != 0 {
			e.Lease = r.Events[s.prior-1].Lease
		}
		if s.name == lost {
			e.RemainingSessions = nil
		}
		*e.UpstreamWrites = s.writes
		r.Events = append(r.Events, e)
	}
	return p, r
}

func TestSynthetic(t *testing.T) {
	p, r := fixture("cloud", subUser)
	q, s := fixture("zsvirt", normal)
	h := history{}
	if !h.check(p, r, p.Platform, p.AccountType) || !h.check(q, s, q.Platform, q.AccountType) {
		t.Fatal("synthetic baseline")
	}
	for name, change := range map[string]func(*report){
		"missing exit":           func(r *report) { r.Events[0].ExitReadback = "" },
		"shared exit":            func(r *report) { r.Events[6].ExitReadback = r.Events[0].ExitReadback },
		"local denial exit":      func(r *report) { r.Events[1].ExitReadback = sum([]byte("unexpected")) },
		"missing session ledger": func(r *report) { r.CAPZSessions = "" },
		"missing audit":          func(r *report) { delete(r.Scans, "ManagerAudit") },
		"upstream":               func(r *report) { *r.Events[5].UpstreamWrites = 1 },
		"replay":                 func(r *report) { r.Events[7].Lease = r.Events[0].Lease },
		"stale":                  func(r *report) { r.Events[8].Revision = r.Events[0].Revision },
		"restart":                func(r *report) { r.Events[11].Controller = r.Events[0].Controller },
		"residual":               func(r *report) { *r.Events[14].RemainingSessions = 1 },
		"exposed":                func(r *report) { *r.Scans["GatewayLogs"].Matches = 1 },
		"missing":                func(r *report) { r.Events = r.Events[1:] },
		"wrong scope":            func(r *report) { r.Events[0].Actor = p.Foreign },
	} {
		t.Run(name, func(t *testing.T) {
			_, item := fixture("cloud", subUser)
			change(&item)
			if (history{}).check(p, item, p.Platform, p.AccountType) {
				t.Fatal("invalid evidence accepted")
			}
		})
	}
	h = history{}
	s.Events[0].GatewayAudit = r.Events[0].DispatchAudit
	if !h.check(p, r, p.Platform, p.AccountType) || h.check(q, s, q.Platform, q.AccountType) {
		t.Fatal("shared record")
	}
}
