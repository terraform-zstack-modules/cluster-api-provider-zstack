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

// Package retirement gates request cancellation. CAPI and the machine
// reconciler retain exclusive ownership of drain hooks and VM retirement.
package retirement

import (
	"context"
	"time"

	"k8s.io/apimachinery/pkg/types"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/hostverify"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/nodeverify"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
)

type Phase string

const (
	Blocked  Phase = "CancellationUnconfirmed"
	Fence    Phase = "FenceProvisioning"
	Waiting  Phase = "WaitingForOriginalTask"
	Drain    Phase = "Drain"
	Detach   Phase = "DetachMember"
	Isolate  Phase = "Isolate"
	Revoke   Phase = "RevokeTrust"
	Clear    Phase = "ClearDelivery"
	Collect  Phase = "CancelEvidence"
	Delete   Phase = "DeleteOriginalCluster"
	Recycle  Phase = "WaitingForRetirement"
	Prune    Phase = "RemoveDerivedObjects"
	Withdraw Phase = "WithdrawRegistration"
	Close    Phase = "CloseProbesAndGrants"
	Release  Phase = "ReturnAddressAndQuota"
	Done     Phase = "Released"
)

// Original comes from the immutable history, including machines previously
// scaled down. Keep a separate live result per original operation ID.
type Original struct {
	Create            c.Operation
	InfrastructureUID types.UID
	Task, ImageID     string
}

type Machine struct {
	Original
	// NeverSubmitted requires a sealed journal with no possible dispatch.
	NeverSubmitted                                bool
	Receipt                                       c.Receipt
	Inventory                                     c.RecycleTarget
	Claim                                         *vm.RetireClaim
	Target                                        nodeverify.Target
	Evidence                                      *reg.CleanupFiles
	Drained, MemberAbsent, Isolated, TrustRevoked bool
}

// Snapshot is an authoritative, versioned join of the protected creation
// journal and independent site observations. Never source it from user status.
// Revision covers all fields and every original; it must survive restart.
type Snapshot struct {
	JournalRevision                                          string
	Target                                                   approval.Target
	Owner                                                    webhook.RequestOwner
	Binding                                                  lease.Binding
	Revision                                                 string
	ValidUntil                                               time.Time
	Fenced, NoSubmission, SubmissionSettled, HistoryComplete bool
	Originals                                                []Original
	Machines                                                 map[string]Machine
	ObjectsGone, ExternalPreserved, GrantsGone, ProbesGone   bool
	Unexplained                                              *int
}

// Apply can advance only the stated phase. The adapter checks current
// authority and Revision atomically with its durable one-shot claim. Unknown
// replies are reconciled by reading the claim; never blindly repeat a write.
type Work struct {
	Target   approval.Target
	Revision string
	Phase    Phase
	Original Original
}

type Source interface {
	RecordHandoff(context.Context, Snapshot) error
	Observe(context.Context, approval.Target) (Snapshot, error)
	Apply(context.Context, Work) error
}

func (m Machine) valid(scope c.Scope, b lease.Binding) bool {
	op := m.Create
	if op.Check(scope, c.Create) != c.NoFailure || op.Binding.ClusterUID != string(b.ClusterUID) || m.InfrastructureUID == "" || m.ImageID == "" {
		return false
	}
	if m.NeverSubmitted {
		return m.Claim == nil && m.Task == "" && m.Receipt == (c.Receipt{}) && m.Inventory == (c.RecycleTarget{})
	}
	if !hostverify.Completed(op, m.Receipt) || m.Task != m.Receipt.TaskID() {
		return false
	}
	v := m.Inventory
	if v.Binding != op.Binding || v.ImageID != m.ImageID || v.RootVolumeUUID == "" || v.RootVolumeUUID == v.Binding.VMUUID {
		return false
	}
	if m.Claim != nil && *m.Claim != (vm.RetireClaim{Operation: vm.RetireOperation(op), RootVolumeUUID: v.RootVolumeUUID}) {
		return false
	}
	return v.State == c.Present || v.State == c.InRecycleBin && m.Claim != nil
}

func (s Snapshot) accounted(scope c.Scope) bool {
	if len(s.Originals) != len(s.Machines) || !s.HistoryComplete || !s.SubmissionSettled {
		return false
	}
	seen := map[string]bool{}
	for _, origin := range s.Originals {
		m, ok := s.Machines[origin.Create.ID]
		if !ok || m.Original != origin || !m.valid(scope, s.Binding) {
			return false
		}
		for _, id := range []string{origin.Create.ID, origin.Create.Binding.VMUUID, origin.Create.Binding.MachineUID, string(origin.InfrastructureUID), m.Inventory.RootVolumeUUID} {
			if id != "" && seen[id] {
				return false
			}
			seen[id] = true
		}
	}
	return true
}

func (s Snapshot) work(phase Phase) Work {
	return Work{Target: s.Target, Revision: s.Revision, Phase: phase}
}

// Complete each phase for the entire frozen inventory before advancing.
func (s Snapshot) next() Work {
	for _, phase := range []Phase{Drain, Detach, Isolate, Revoke, Collect} {
		for _, row := range s.Originals {
			m := s.Machines[row.Create.ID]
			if m.NeverSubmitted || m.Inventory.State == c.InRecycleBin {
				continue
			}
			completed := map[Phase]bool{Drain: m.Drained, Detach: m.MemberAbsent, Isolate: m.Isolated, Revoke: m.TrustRevoked, Collect: m.Evidence != nil}
			if !completed[phase] {
				w := s.work(phase)
				w.Original = row
				return w
			}
		}
	}
	return s.work(Delete)
}

func (s Snapshot) retired() bool {
	for _, m := range s.Machines {
		if !m.NeverSubmitted && (m.Inventory.State != c.InRecycleBin || !m.MemberAbsent || !m.TrustRevoked || !m.Isolated || !m.Drained) {
			return false
		}
	}
	return true
}
