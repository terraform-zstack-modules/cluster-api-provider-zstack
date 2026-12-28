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

package vm

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	. "github.com/onsi/gomega"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/task"
)

const testRootID = "root"

type recycleFake struct {
	*testCompute
	target          c.RecycleTarget
	reads, writes   atomic.Int32
	drift           bool
	inventoryReason c.Reason
}

func (s *recycleFake) InspectRetirement(_ context.Context, _ c.Binding) (c.RecycleTarget, c.Reason) {
	target := s.target
	if s.reads.Add(1) > 1 && s.drift {
		target.RootVolumeUUID = "swapped"
	}
	return target, s.inventoryReason
}

func (s *recycleFake) RetireVM(ctx context.Context, op c.Operation) c.Receipt {
	if ClaimRetirement(ctx, op) != c.Allowed {
		return c.NewReceipt(c.Unknown, "", c.Conflict)
	}
	s.writes.Add(1)
	return c.NewReceipt(c.Unknown, "", c.Timeout)
}

func recycleFor(t *testing.T, platform c.Platform) (CreateRecord, *recycleFake, Retirement) {
	t.Helper()
	f := provisionSetup(t)
	record := f.journal.record
	record.State = Claimed
	record.Intent.Operation.Binding.Scope.Platform = platform
	f.cloud.caps.Scope = record.Intent.Operation.Binding.Scope
	if platform == c.ZSvirt {
		record.Intent.FixedIP = ""
	}
	compute := &recycleFake{testCompute: f.cloud, target: c.RecycleTarget{Binding: record.Intent.Operation.Binding, RootVolumeUUID: testRootID, ImageID: record.Parameters.ImageID, State: c.Present}}
	var claimed atomic.Bool
	service := Retirement{Authorize: func(context.Context, c.Binding) c.Decision { return c.Allowed }, Claim: func(_ context.Context, claim RetireClaim) c.Decision {
		if claim.Operation != RetireOperation(record.Intent.Operation) || claim.RootVolumeUUID != testRootID || !claimed.CompareAndSwap(false, true) {
			return c.Unverified
		}
		return c.Allowed
	}}
	return record, compute, service
}

func TestRetirementConcurrency(t *testing.T) {
	record, compute, service := recycleFor(t, c.Cloud)
	g := NewWithT(t)
	g.Expect(ClaimRetirement(t.Context(), RetireOperation(record.Intent.Operation))).To(Equal(c.Denied))
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { service.observe(t.Context(), compute, record, nil, "") })
	}
	wg.Wait()
	g.Expect(compute.writes.Load()).To(Equal(int32(1)))
	claim := &RetireClaim{Operation: RetireOperation(record.Intent.Operation), RootVolumeUUID: testRootID}
	service.Claim = func(context.Context, RetireClaim) c.Decision {
		t.Fatal("resubmitted an uncertain claim")
		return c.Denied
	}
	g.Expect(service.observe(t.Context(), compute, record, claim, "").Recycled).To(BeFalse())
	compute.target.State = c.ConfirmedRemoved
	g.Expect(service.observe(t.Context(), compute, record, claim, "").Recycled).To(BeFalse())
	compute.target.State = c.InRecycleBin
	g.Expect(service.observe(t.Context(), compute, record, claim, "").Recycled).To(BeTrue())
}

func TestPendingCreateAndRootSwap(t *testing.T) {
	record, compute, service := recycleFor(t, c.Cloud)
	g := NewWithT(t)
	compute.poll = c.NewReceipt(c.Accepted, createJob, c.NoFailure)
	g.Expect(service.observe(t.Context(), compute, record, nil, createJob).Reason).To(Equal("WaitingForCreateTask"))
	g.Expect(compute.reads.Load()).To(BeZero())
	compute.poll = c.NewReceipt(c.Completed, createJob, c.NoFailure)
	compute.drift = true
	g.Expect(service.observe(t.Context(), compute, record, nil, createJob).Recycled).To(BeFalse())
	g.Expect(compute.reads.Load()).To(Equal(int32(2)))
	g.Expect(compute.writes.Load()).To(BeZero())
}

func TestExpiredCreateRetirement(t *testing.T) {
	record, compute, service := recycleFor(t, c.ZSvirt)
	g := NewWithT(t)
	op := record.Intent.Operation
	compute.poll = c.NewReceipt(c.Unknown, op.ID, c.NotFound)
	compute.instances = []c.Instance{{
		Binding: op.Binding, State: c.Present, Protected: true, Addresses: []string{workerIP},
	}}
	compute.readFailure = c.NoFailure
	// A successful resource lookup retains the expired job ID in machine status.
	obs := task.Resume(record.Intent, op.ID).Observe(t.Context(), compute, compute.caps, record.Intent, time.Now())
	g.Expect(obs.Phase()).To(Equal(task.Confirmed))
	g.Expect(obs.TaskID()).To(Equal(op.ID))
	result := service.observe(t.Context(), compute, record, nil, obs.TaskID())
	g.Expect(result.Reason).To(Equal(RetirePending))
	g.Expect(result.Recycled).To(BeFalse())
	g.Expect(compute.reads.Load()).To(Equal(int32(2)))
	g.Expect(compute.writes.Load()).To(Equal(int32(1)))
	g.Expect(compute.calls).To(Equal([]string{"poll:" + op.ID, lookupCall, "poll:" + op.ID}))
	claim := &RetireClaim{Operation: RetireOperation(op), RootVolumeUUID: testRootID}
	g.Expect(service.observe(t.Context(), compute, record, claim, obs.TaskID()).Recycled).To(BeFalse())
	compute.target.State = c.InRecycleBin
	g.Expect(service.observe(t.Context(), compute, record, claim, obs.TaskID()).Recycled).To(BeTrue())
	g.Expect(compute.writes.Load()).To(Equal(int32(1)))
}

func TestUnsettledCreateGuards(t *testing.T) {
	for _, tc := range []struct {
		name     string
		platform c.Platform
		mutate   func(*recycleFake, string) string
	}{
		{"cloud", c.Cloud, nil},
		{"outstanding", c.ZSvirt, func(s *recycleFake, id string) string {
			s.poll = c.NewReceipt(c.Accepted, id, c.NoFailure)
			return id
		}},
		{"missing receipt ID", c.ZSvirt, func(s *recycleFake, id string) string {
			s.poll = c.NewReceipt(c.Unknown, "", c.NotFound)
			return id
		}},
		{"foreign receipt ID", c.ZSvirt, func(s *recycleFake, id string) string {
			s.poll = c.NewReceipt(c.Unknown, createJob, c.NotFound)
			return id
		}},
		{"wrong operation", c.ZSvirt, func(s *recycleFake, _ string) string {
			s.poll = c.NewReceipt(c.Unknown, createJob, c.NotFound)
			return createJob
		}},
		{"query unavailable", c.ZSvirt, func(s *recycleFake, id string) string {
			s.caps.TaskQuery = c.Denied
			return id
		}},
		{"timeout", c.ZSvirt, func(s *recycleFake, id string) string {
			s.poll = c.NewReceipt(c.Unknown, id, c.Timeout)
			return id
		}},
		{"forbidden", c.ZSvirt, func(s *recycleFake, id string) string {
			s.poll = c.NewReceipt(c.Unknown, id, c.PermissionDenied)
			return id
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			record, compute, service := recycleFor(t, tc.platform)
			id := record.Intent.Operation.ID
			compute.poll = c.NewReceipt(c.Unknown, id, c.NotFound)
			if tc.mutate != nil {
				id = tc.mutate(compute, id)
			}
			g := NewWithT(t)
			g.Expect(service.observe(t.Context(), compute, record, nil, id).Reason).To(Equal("WaitingForCreateTask"))
			g.Expect(compute.reads.Load()).To(BeZero())
			g.Expect(compute.writes.Load()).To(BeZero())
		})
	}
}

func TestExpiredCreateRequiresInventory(t *testing.T) {
	for name, mutate := range map[string]func(*recycleFake, *Retirement){
		"unseen VM":           func(s *recycleFake, _ *Retirement) { s.inventoryReason = c.NotFound },
		"uncertain inventory": func(s *recycleFake, _ *Retirement) { s.inventoryReason = c.Timeout },
		"foreign project":     func(s *recycleFake, _ *Retirement) { s.target.Binding.Scope.Project = "other" },
		"scope mismatch":      func(s *recycleFake, _ *Retirement) { s.caps.Scope.ConnectionID = "foreign-connection" },
		"missing root":        func(s *recycleFake, _ *Retirement) { s.target.RootVolumeUUID = "" },
		"foreign image":       func(s *recycleFake, _ *Retirement) { s.target.ImageID = "foreign-image" },
		"changed root":        func(s *recycleFake, _ *Retirement) { s.drift = true },
		"permission denied":   func(s *recycleFake, _ *Retirement) { s.caps.Permissions[c.VMRetire] = c.Denied },
		"revoked before claim": func(_ *recycleFake, r *Retirement) {
			var checks int
			r.Authorize = func(context.Context, c.Binding) c.Decision {
				checks++
				if checks > 1 {
					return c.Denied
				}
				return c.Allowed
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			record, compute, service := recycleFor(t, c.ZSvirt)
			id := record.Intent.Operation.ID
			compute.poll = c.NewReceipt(c.Unknown, id, c.NotFound)
			mutate(compute, &service)
			service.Claim = func(context.Context, RetireClaim) c.Decision {
				t.Fatal("unsafe retirement claim")
				return c.Denied
			}
			g := NewWithT(t)
			g.Expect(service.observe(t.Context(), compute, record, nil, id).Recycled).To(BeFalse())
			g.Expect(compute.writes.Load()).To(BeZero())
		})
	}
}
