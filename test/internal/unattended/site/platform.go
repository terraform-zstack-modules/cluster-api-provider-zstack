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

package site

import (
	"encoding/json"
	"regexp"
	"strings"
	"time"

	strict "sigs.k8s.io/json"

	g "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	u "github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/unattended"
)

const runningState = "Running"

var compactID = regexp.MustCompile("^[0-9a-f]{32}$")

func compact(id string) bool { return compactID.MatchString(id) && strings.Trim(id, "0") != "" }

// JobID extracts correlation only. An unknown response with an original
// task is useful for lookup but cannot establish execution or completion.
func JobID(raw []byte) (string, error) {
	if len(raw) == 0 || len(raw) > 65536 {
		return "", ErrObservation
	}
	var r g.Result
	if bad, err := strict.UnmarshalStrict(raw, &r); err != nil || len(bad) > 0 || !compact(r.TaskID) ||
		r.Outcome == c.Rejected || r.Outcome > c.Rejected || r.CatalogSHA256 != "" || r.Inventory != nil || r.Recycle != nil || r.Instance != nil {
		return "", ErrObservation
	}
	return r.TaskID, nil
}

// NativeAudit is the requested field projection of Audits. The platform's
// createTime is when it persisted the completed audit, not VM state time.
type NativeAudit struct {
	ID         int64  `json:"id"`
	APIName    string `json:"apiName"`
	CreateTime int64  `json:"createTime"`
	Duration   int64  `json:"duration"`
	Request    string `json:"requestUuid"`
	VM         string `json:"resourceUuid"`
	Account    string `json:"operatorAccountUuid"`
	Success    bool   `json:"success"`
}

type ActionReceipt struct {
	Action                                                      g.Action
	Operation, Task, VM, Account, Version                       string
	Root, RequestUID, ClusterUID, InfrastructureUID, MachineUID string
	VisibleAt                                                   time.Time
}

var apiNames = map[g.Action]string{
	g.CreateVM: "org.zstack.header.vm.APICreateVmInstanceMsg",
	g.StopVM:   "org.zstack.header.vm.APIStopVmInstanceMsg",
	g.StartVM:  "org.zstack.header.vm.APIStartVmInstanceMsg",
	g.RetireVM: "org.zstack.header.vm.APIDestroyVmInstanceMsg",
}

// AuditScope binds the resource owner from the independently read
// connection to the operator digest signed into this platform's plan.
type AuditScope struct {
	Platform, Owner, Automation string
}

func (s AuditScope) allows(owner, operator string) bool {
	if !compact(owner) || !compact(operator) || s.Owner != owner {
		return false
	}
	switch s.Platform {
	case cloudPlatform:
		if owner == operator {
			return false
		}
	case virtPlatform:
		if owner != operator {
			return false
		}
	default:
		return false
	}
	encoded, err := json.Marshal([]string{s.Platform, owner, operator})
	return err == nil && u.Digest(encoded) == s.Automation
}

func (a NativeAudit) matches(r ActionReceipt, scope AuditScope) bool {
	return compact(r.Task) && compact(r.VM) && compact(r.Account) && r.Operation != "" && a.ID > 0 && a.Success &&
		a.CreateTime >= 1000000000000 && a.CreateTime < 10000000000000 && a.Duration > 0 && a.Duration <= 86400000 &&
		a.Request == r.Task && scope.allows(r.Account, a.Account) && a.VM == r.VM && a.APIName != "" && a.APIName == apiNames[r.Action]
}

// StateTime preserves the platform's exact native representation and the
// independently checked clock offset. A task-bound inventory or an
// independently verified immutable retirement snapshot is required.
type StateTime struct {
	Task, VM, State, LastOpDate, Clock string
	OffsetMinutes                      int
}

func (s StateTime) interval() (time.Time, time.Duration, error) {
	if s.OffsetMinutes < -12*60 || s.OffsetMinutes > 14*60 {
		return time.Time{}, 0, ErrObservation
	}
	loc := time.FixedZone("", 60*s.OffsetMinutes)
	t, err := time.ParseInLocation("Jan 2, 2006 3:04:05 PM", s.LastOpDate, loc)
	resolution := time.Second
	if err != nil {
		t, err = time.Parse(time.RFC3339Nano, s.LastOpDate)
		_, offset := t.Zone()
		if err != nil || offset != 60*s.OffsetMinutes {
			return time.Time{}, 0, ErrObservation
		}
		if _, after, ok := strings.Cut(s.LastOpDate, "."); ok {
			for _, digit := range after {
				if digit < '0' || digit > '9' {
					break
				}
				resolution /= 10
			}
		}
	}
	if resolution < time.Nanosecond {
		return time.Time{}, 0, ErrObservation
	}
	return t.UTC(), resolution, nil
}

// Bounds never substitutes the watch timestamp for a platform change.
// State is the recorded platform terminal-state timestamp at its native
// precision. StartToVisible is an independent, stricter upper-bound check.
type Bounds struct {
	State                                     time.Time
	Precision, StateToVisible, StartToVisible time.Duration
}

func BoundsFor(r ActionReceipt, a NativeAudit, s StateTime, clock string, scope AuditScope) (Bounds, error) {
	states := map[g.Action]string{g.CreateVM: runningState, g.StartVM: runningState, g.StopVM: "Stopped", g.RetireVM: "Destroyed"}
	if !a.matches(r, scope) || !digest.MatchString(clock) || s.Clock != clock || s.VM != r.VM || s.Task != r.Task || s.State != states[r.Action] ||
		r.VisibleAt.IsZero() || r.VisibleAt.Location() != time.UTC || r.Version == "" {
		return Bounds{}, ErrObservation
	}
	t, res, err := s.interval()
	audit := time.UnixMilli(a.CreateTime).UTC()
	start := time.UnixMilli(a.CreateTime - a.Duration).UTC()
	if err != nil || !t.Add(res).After(start) || t.After(audit) || t.After(r.VisibleAt) || start.After(r.VisibleAt) {
		return Bounds{}, ErrObservation
	}
	return Bounds{State: t, Precision: res, StateToVisible: r.VisibleAt.Sub(t), StartToVisible: r.VisibleAt.Sub(start)}, nil
}
