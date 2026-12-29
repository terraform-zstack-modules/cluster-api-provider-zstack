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

// Package faults checks redacted recovery records. It has no platform credentials.
package faults

import (
	"regexp"
	"slices"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/util/validation"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
)

const (
	earlierRestarted = "EarlierRestarted"
	live             = "capz-submission/v1"
	synthetic        = "capz-submission/synthetic"
	loss             = "Loss"
	restart          = "Restart"
	both             = "LossRestart"
	running          = "Running"
)

var (
	compact = regexp.MustCompile("^[0-9a-f]{32}$")
	guid    = regexp.MustCompile("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
	digest  = regexp.MustCompile("^[0-9a-f]{64}$")
	version = regexp.MustCompile("^(0|[1-9][0-9]*)([.](0|[1-9][0-9]*)){2,3}$")
	key     = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")
)

func validID(x string, pattern *regexp.Regexp) bool {
	return pattern.MatchString(x) && strings.Trim(x, "0-") != ""
}

// The independent recorder seals each intent before forwarding the POST.
type campaign struct {
	Schema, CandidateSHA256 string
	Targets                 []target
}
type environment struct {
	Scope                                                            c.Scope
	ServerVersion, AccountUUID, ManagementUID, ClusterUID, ActorUUID string
}
type target struct {
	Environment environment
	Slots       []intent
	Guard       instance
}
type intent struct {
	Scenario, Name, MachineUID, InfrastructureUID, VMUUID, CreateID, BindingSHA256, JournalSHA256 string
}
type instance struct {
	VMUUID, RootUUID, AccountUUID, Name, OwnerUID, State string
}
type report struct {
	Schema, TargetSHA256 string
	Results              []result
}
type result struct {
	Environment environment
	Cases       []recovery
	Cleanup     retirement
}
type retirement struct {
	At                                             time.Time
	VMUUID, RootUUID, OwnerUID, VMState, RootState string
}
type recovery struct {
	Original, Recovered                                     intent
	Before, After                                           snapshot
	Events                                                  []event
	Gateway, Platform                                       counts
	JobUUID, ActorUUID, StatusVMUUID, ProviderID, Condition string
}
type snapshot struct {
	At        time.Time
	Instances []instance
}
type event struct {
	Kind, VMUUID, CreateID, SourceVMUUID, PodUID, TaskID, Condition string
	At                                                              time.Time
}
type counts struct{ Create, Claim, Destroy, Other *uint }

func (w counts) valid() bool {
	return w.Create != nil && *w.Create == 1 && w.Claim != nil && *w.Claim == 0 &&
		w.Destroy != nil && *w.Destroy == 0 && w.Other != nil && *w.Other == 0
}
func (e environment) valid(platform c.Platform) bool {
	s := e.Scope
	return s.Platform == platform && len(validation.IsDNS1123Label(s.Namespace)) == 0 &&
		key.MatchString(s.ConnectionID) && key.MatchString(s.Project) &&
		len(e.ServerVersion) <= 128 && version.MatchString(e.ServerVersion) &&
		validID(e.AccountUUID, compact) && validID(e.ActorUUID, compact) && e.AccountUUID != e.ActorUUID &&
		validID(e.ManagementUID, guid) && validID(e.ClusterUID, guid) && e.ManagementUID != e.ClusterUID
}

type identities map[string]bool

func (ids identities) add(values ...string) bool {
	for _, v := range values {
		if ids[v] {
			return false
		}
		ids[v] = true
	}
	return true
}

func (i intent) valid(scenario string, ids identities) bool {
	return i.Scenario == scenario && len(validation.IsDNS1123Subdomain(i.Name)) == 0 &&
		validID(i.MachineUID, guid) && validID(i.InfrastructureUID, guid) &&
		validID(i.VMUUID, compact) && validID(i.CreateID, compact) &&
		validID(i.BindingSHA256, digest) && validID(i.JournalSHA256, digest) &&
		ids.add(i.MachineUID, i.InfrastructureUID, i.VMUUID, i.CreateID, i.BindingSHA256, i.JournalSHA256)
}

// Snapshots cover the isolated campaign, including unexpected matches by name,
// owner and job. No unrelated provisioning is allowed during the window.
func (s snapshot) matches(expected map[string]instance) bool {
	if s.Instances == nil || len(s.Instances) != len(expected) {
		return false
	}
	seen := identities{}
	for _, vm := range s.Instances {
		want, ok := expected[vm.VMUUID]
		if !ok || !seen.add(vm.VMUUID) || vm != want {
			return false
		}
	}
	return true
}

func (r recovery) matches(i intent, e environment) bool {
	b := c.Binding{Scope: e.Scope, ClusterUID: e.ClusterUID, MachineUID: i.MachineUID, VMUUID: i.VMUUID}
	return i == r.Original && i == r.Recovered && r.Gateway.valid() && r.Platform.valid() &&
		r.ActorUUID == e.ActorUUID && r.JobUUID == i.CreateID && r.StatusVMUUID == i.VMUUID &&
		r.ProviderID == identity.ProviderID(b) && r.Condition == "Provisioned"
}

func sequence(scenario string) []string {
	steps := []string{"Claimed", "Create", "Accepted"}
	switch scenario {
	case loss:
		steps = append(steps, "Lost")
	case restart:
		steps = append(steps, "Delivered", "TaskObserved", "Paused", "StatusCleared", "Stopped",
			"Restarted", "Resumed")
	case both:
		steps = append(steps, "Lost", "Restarted", "Empty", "Empty", "Waiting", "Foreign", "Blocked", "Restored")
	}
	return append(steps, "Unique", "Confirmed")
}

func expectedEvent(kind string, i intent, guard, pod string) event {
	v := event{Kind: kind, VMUUID: i.VMUUID, CreateID: i.CreateID}
	switch kind {
	case "Claimed", "Restarted", "Confirmed", earlierRestarted, "Paused", "Resumed":
		v.PodUID = pod
	case "TaskObserved":
		v.PodUID, v.TaskID = pod, i.CreateID
	case "StatusCleared":
		v.Condition = "NoStatusOrTask"
	case "Waiting":
		v.PodUID, v.Condition = pod, "ProvisioningUncertain"
	case "Foreign":
		v.SourceVMUUID = guard
	case "Blocked":
		v.PodUID, v.Condition = pod, "ProvisioningBlocked"
	}
	return v
}

func later(at, previous time.Time) bool {
	_, offset := at.Zone()
	return offset == 0 && at.After(previous)
}

func (r recovery) timeline(pod *string, guard string, ids identities) bool {
	i := r.Original
	want := sequence(i.Scenario)
	// A denied status write while the webhook was offline can leave one
	// additional, independently verified Pod replacement before the exercise.
	if i.Scenario == restart && len(r.Events) > 4 && r.Events[4].Kind == earlierRestarted {
		want = slices.Insert(want, 4, earlierRestarted)
	}
	if len(want) != len(r.Events) {
		return false
	}
	prev := r.Before.At
	for n, kind := range want {
		v := r.Events[n]
		if kind == "Restarted" || kind == earlierRestarted || *pod == "" {
			if !validID(v.PodUID, guid) || !ids.add(v.PodUID) {
				return false
			}
			*pod = v.PodUID
		}
		expected := expectedEvent(kind, i, guard, *pod)
		expected.At = v.At
		if v != expected || !later(v.At, prev) {
			return false
		}
		prev = v.At
	}
	return later(r.After.At, prev)
}

func (r recovery) inventory(i intent, account string, vms map[string]instance, ids identities) bool {
	if !r.Before.matches(vms) {
		return false
	}
	for _, vm := range r.After.Instances {
		if vm.VMUUID != i.VMUUID {
			continue
		}
		want := instance{i.VMUUID, vm.RootUUID, account, i.Name, i.MachineUID, running}
		if vm != want || !validID(vm.RootUUID, compact) || !ids.add(vm.RootUUID) {
			return false
		}
		vms[i.VMUUID] = want
	}
	return vms[i.VMUUID].VMUUID == i.VMUUID && r.After.matches(vms)
}

func (t target) guardValid(r result, ids identities) bool {
	g := t.Guard
	d := r.Cleanup
	return g.Name == t.Slots[2].Name && g.AccountUUID == t.Environment.AccountUUID &&
		validID(g.VMUUID, compact) && validID(g.RootUUID, compact) && validID(g.OwnerUID, guid) &&
		ids.add(g.VMUUID, g.RootUUID, g.OwnerUID) && (g.State == running || g.State == "Stopped") &&
		later(d.At, r.Cases[2].After.At) && d.VMUUID == g.VMUUID && d.RootUUID == g.RootUUID &&
		d.OwnerUID == g.OwnerUID && d.VMState == "Destroyed" && d.RootState == "Deleted"
}

func (t target) verify(r result, ids identities) bool {
	if r.Environment != t.Environment || len(t.Slots) != 3 || len(r.Cases) != 3 || !t.guardValid(r, ids) {
		return false
	}
	var pod string
	var last time.Time
	vms := map[string]instance{}
	names := identities{}
	for n, scenario := range []string{loss, restart, both} {
		i, rec := t.Slots[n], r.Cases[n]
		if scenario == both {
			vms[t.Guard.VMUUID] = t.Guard
		}
		if !i.valid(scenario, ids) || !names.add(i.Name) || !later(rec.Before.At, last) ||
			!rec.matches(i, t.Environment) || !rec.timeline(&pod, t.Guard.VMUUID, ids) ||
			!rec.inventory(i, t.Environment.AccountUUID, vms, ids) {
			return false
		}
		last = rec.After.At
	}
	return true
}

func verify(t campaign, r report, schema, hash string) bool {
	if t.Schema != schema || r.Schema != schema || r.TargetSHA256 != hash || !validID(hash, digest) ||
		!validID(t.CandidateSHA256, digest) || len(t.Targets) != 2 || len(r.Results) != 2 {
		return false
	}
	ids := identities{}
	if t.Targets[0].Environment.Scope.ConnectionID == t.Targets[1].Environment.Scope.ConnectionID {
		return false
	}
	for n, p := range []c.Platform{c.Cloud, c.ZSvirt} {
		x := t.Targets[n]
		e := x.Environment
		if !e.valid(p) || !ids.add(e.ManagementUID, e.ClusterUID, e.ActorUUID) || !x.verify(r.Results[n], ids) {
			return false
		}
	}
	return true
}
