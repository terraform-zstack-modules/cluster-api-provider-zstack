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

	. "github.com/onsi/gomega"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

const testRootID = "root"

type recycleFake struct {
	*testCompute
	target        c.RecycleTarget
	reads, writes atomic.Int32
	drift         bool
}

func (s *recycleFake) InspectRetirement(_ context.Context, _ c.Binding) (c.RecycleTarget, c.Reason) {
	target := s.target
	if s.reads.Add(1) > 1 && s.drift {
		target.RootVolumeUUID = "swapped"
	}
	return target, c.NoFailure
}

func (s *recycleFake) RetireVM(ctx context.Context, op c.Operation) c.Receipt {
	if ClaimRetirement(ctx, op) != c.Allowed {
		return c.NewReceipt(c.Unknown, "", c.Conflict)
	}
	s.writes.Add(1)
	return c.NewReceipt(c.Unknown, "", c.Timeout)
}

func recycleSetup(t *testing.T) (CreateRecord, *recycleFake, Retirement) {
	t.Helper()
	f := provisionSetup(t)
	record := f.journal.record
	record.State = Claimed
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
	record, compute, service := recycleSetup(t)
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
	record, compute, service := recycleSetup(t)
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
