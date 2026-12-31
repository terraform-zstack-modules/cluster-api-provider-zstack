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

// Package maintenance coordinates preapproved StopStart operations. It owns
// neither the source of approval nor the evidence used to resolve lost replies.
package maintenance

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	strict "sigs.k8s.io/json"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
	gw "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	nv "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/nodeverify"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

const (
	LedgerName = "capz-maintenance"
	Stopping   = "StopClaimed"
	Starting   = "StartClaimed"
	Checking   = "AwaitingCleanup"
	Complete   = "MaintenanceConfirmed"
)

var (
	ErrDenied   = errors.New("MaintenanceDenied")
	ErrBusy     = errors.New("MaintenanceBusy")
	ErrLedger   = errors.New("MaintenanceLedgerUnavailable")
	ErrUnknown  = errors.New("PowerOutcomeUnknown")
	ErrEvidence = errors.New("MaintenanceEvidencePending")
	compact     = regexp.MustCompile("^[0-9a-f]{32}$")
)

type Machine struct {
	Original                      nv.Target
	RequestUID, InfrastructureUID string
	SingleControlPlane            bool
}

type Window struct {
	Machine
	ApprovalID, StopID, StartID string
	Opens, Closes               time.Time
}

func (w Window) canonical() Window {
	w.Opens = w.Opens.UTC()
	w.Closes = w.Closes.UTC()
	return w
}

func (w Window) target(action gw.Action) gw.Target {
	id := w.StopID
	if action == gw.StartVM {
		id = w.StartID
	}
	return gw.Target{RequestUID: w.RequestUID, InfrastructureUID: w.InfrastructureUID, Create: w.Original.Subject.Delivery.Create, OperationID: id, Action: action}
}

func (w Window) valid(m Machine) bool {
	t := m.Original
	s := t.Subject
	op := s.Delivery.Create
	scope := op.Binding.Scope
	if w.Machine != m || op.Check(scope, c.Create) != c.NoFailure || !s.Delivery.Version.Valid() || s.NodeUID == "" ||
		s.MachineInfrastructureUID == "" || t.Infrastructure.Namespace != scope.Namespace || t.Infrastructure.Name == "" ||
		!wire.ValidBoot(s.BootID) || m.RequestUID == "" || m.InfrastructureUID == "" || !w.Opens.Before(w.Closes) {
		return false
	}
	seen := map[string]bool{}
	for _, id := range []string{w.ApprovalID, w.StopID, w.StartID, op.ID, op.Binding.VMUUID, s.TagUUID} {
		if !compact.MatchString(id) || strings.Trim(id, "0") == "" || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}

type Record struct {
	Window
	Phase                                                 string
	StopTask, StartTask                                   string
	BeforeAudit, AfterAudit                               string
	StopClaimed, Stopped, StartClaimed, Running, Verified time.Time
	NewBootID                                             string
	InterruptionObserved                                  bool
}

// Valid checks journal structure and ordering. It does not grant permission
// to resume maintenance or replace a fresh platform or controller read.
func (j Record) Valid() bool {
	if j.StopTask != "" && !compact.MatchString(j.StopTask) || j.StartTask != "" && !compact.MatchString(j.StartTask) {
		return false
	}
	if !j.valid(j.Machine) || !compact.MatchString(j.BeforeAudit) || j.StopClaimed.Before(j.Opens) || !j.StopClaimed.Before(j.Closes) {
		return false
	}
	switch j.Phase {
	case Complete:
		if j.Verified.Before(j.Running) || j.AfterAudit == "" {
			return false
		}
		fallthrough
	case Checking:
		if j.Running.Before(j.StartClaimed) || j.SingleControlPlane && !j.InterruptionObserved || j.Phase == Checking && !j.Verified.IsZero() {
			return false
		}
		if (j.AfterAudit != "" || j.NewBootID != "") && (!compact.MatchString(j.AfterAudit) || j.AfterAudit == j.BeforeAudit ||
			!wire.ValidBoot(j.NewBootID) || j.NewBootID == j.Original.Subject.BootID) {
			return false
		}
		fallthrough
	case Starting:
		return !j.Stopped.Before(j.StopClaimed) && !j.StartClaimed.Before(j.Stopped) && j.StartClaimed.Before(j.Closes)
	case Stopping:
		return true
	}
	return false
}

type journal struct {
	api       client.Client
	namespace string
	uid       types.UID
}

func (l journal) load(ctx context.Context, m Machine) (*core.ConfigMap, Record, error) {
	var cm core.ConfigMap
	if l.api == nil || l.namespace == "" || l.namespace == m.Original.Infrastructure.Namespace || l.uid == "" ||
		l.api.Get(ctx, client.ObjectKey{Namespace: l.namespace, Name: LedgerName}, &cm) != nil ||
		cm.ResourceVersion == "" || cm.UID != l.uid || cm.DeletionTimestamp != nil || len(cm.BinaryData) > 0 {
		return nil, Record{}, ErrLedger
	}
	var found Record
	id := m.Original.Subject.Delivery.Create.Binding.VMUUID
	for key, raw := range cm.Data {
		var j Record
		if unknown, err := strict.UnmarshalStrict([]byte(raw), &j); err != nil || len(unknown) != 0 || !j.Valid() || key != j.Original.Subject.Delivery.Create.Binding.VMUUID {
			return nil, Record{}, ErrLedger
		}
		if key == id {
			if j.Machine != m {
				return nil, Record{}, ErrDenied
			}
			found = j
		} else if j.Phase != Complete {
			return nil, Record{}, ErrBusy
		}
	}
	return &cm, found, nil
}

func (l journal) save(ctx context.Context, cm *core.ConfigMap, j Record) error {
	if !j.Valid() {
		return ErrLedger
	}
	raw, err := json.Marshal(j)
	if err != nil {
		return ErrLedger
	}
	if cm.Data == nil {
		cm.Data = map[string]string{}
	}
	cm.Data[j.Original.Subject.Delivery.Create.Binding.VMUUID] = string(raw)
	size := 0
	for _, value := range cm.Data {
		size += len(value)
	}
	if size > core.MaxSecretSize || l.api.Update(ctx, cm) != nil {
		return ErrLedger
	}
	return nil
}

// restore rolls back only the exact claim saved by the current writer.
// Never adopt a newer resource version, even when its contents match.
// A start refusal retains the stopped VM's task recovered by read-back.
func (l journal) restore(ctx context.Context, saved *core.ConfigMap, claim, previous Record, cause error) (Record, error) {
	cm, row, err := l.load(ctx, claim.Machine)
	if err != nil || saved.UID != l.uid || cm.ResourceVersion != saved.ResourceVersion || row != claim || ctx.Err() != nil {
		return claim, ErrLedger
	}
	switch {
	case claim.Phase == Stopping && claim.StopTask == "" && previous == (Record{}):
		delete(cm.Data, claim.Original.Subject.Delivery.Create.Binding.VMUUID)
		if l.api.Update(ctx, cm) != nil {
			return claim, ErrLedger
		}
	case claim.Phase == Starting && claim.StartTask == "" && previous.Phase == Stopping && previous.Window == claim.Window && previous.StopTask == claim.StopTask:
		if l.save(ctx, cm, previous) != nil {
			return claim, ErrLedger
		}
	default:
		return claim, ErrLedger
	}
	return previous, cause
}
