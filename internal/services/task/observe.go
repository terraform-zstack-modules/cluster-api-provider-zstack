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

// Package task observes one persisted operation using read-only cloud evidence.
// It cannot submit, retry or cancel a platform operation.
package task

import (
	"context"
	"math/rand/v2"
	"net/netip"
	"slices"
	"time"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

type Phase uint8

const (
	Uncertain Phase = iota // No reliable outcome. Keep observing the same intent.
	PollTask
	VerifyInstance
	NotExecuted // Only the original submission was explicitly rejected.
	Confirmed   // Protected state observed. Retirement policy is checked separately.
	Blocked     // Requires fresh authorization or operator investigation.
)

// Intent is reconstructed from the protected operation and original address
// reservation on each reconcile. A fixed address is required only for the
// corresponding create, never as evidence of ownership.
type Intent struct {
	Operation c.Operation
	FixedIP   string
}

// Observation is returned by value. Only the task ID is a recovery hint;
// neither phase nor cached instance data authorizes a write.
type Observation struct {
	intent       Intent
	phase        Phase
	taskID       string
	instanceOnly bool
	reason       c.Reason
	next         time.Time
	failures     uint8
	instance     c.Instance
}

func (o Observation) Phase() Phase     { return o.phase }
func (o Observation) Reason() c.Reason { return o.reason }
func (o Observation) TaskID() string   { return o.taskID }

// NextCheck is zero for immediate checks and terminal phases.
func (o Observation) NextCheck() time.Time { return o.next }

// Instance returns only the verified state for the same operation.
func (o Observation) Instance(intent Intent) (c.Instance, bool) {
	if o.phase != Confirmed || o.intent != intent {
		return c.Instance{}, false
	}
	vm := o.instance
	vm.Addresses = slices.Clone(vm.Addresses)
	return vm, true
}

// Begin classifies the direct response to a submission, never a receipt read
// from status. Even synchronous success requires independent ownership checks.
func Begin(intent Intent, submission c.Receipt, now time.Time) Observation {
	o := Observation{intent: intent, taskID: submission.TaskID(), reason: submission.Reason()}
	if reason := intent.Operation.Check(intent.Operation.Binding.Scope, intent.Operation.Action); reason != c.NoFailure {
		return o.block(reason)
	}
	if intent.FixedIP != "" {
		addr, err := netip.ParseAddr(intent.FixedIP)
		if err != nil || !addr.Is4() || !addr.IsGlobalUnicast() || intent.Operation.Action != c.Create {
			return o.block(c.InvalidRequest)
		}
	}
	switch submission.Outcome() {
	case c.Rejected:
		o.phase = NotExecuted
	case c.Completed:
		o.phase, o.instanceOnly = VerifyInstance, true
	case c.Accepted:
		o.phase = PollTask
		o.next = now.Add(pollInterval())
	default:
		switch submission.Reason() {
		case c.RateLimited:
			return o.deferRead(now, c.RateLimited)
		case c.Conflict, c.ScopeMismatch, c.InvalidRequest, c.PermissionDenied, c.PermissionUnknown, c.CredentialExpired:
			return o.block(submission.Reason())
		}
	}
	return o
}

// Resume starts read-only recovery after restart, using the operation read
// from protected storage. Missing status is never evidence of non-execution.
func Resume(intent Intent, taskID string) Observation {
	return Begin(intent, c.NewReceipt(c.Unknown, taskID, c.NotFound), time.Time{})
}

// Observe performs at most one task query and one exact VM lookup. Pass the
// latest persisted operation and the current session's capability snapshot.
// The caller schedules the next check instead of holding a session open.
func (o Observation) Observe(ctx context.Context, reader c.Observer, caps c.Capabilities, current Intent, now time.Time) Observation {
	if current != o.intent {
		return o.block(c.Conflict)
	}
	if reason := current.Operation.Check(caps.Scope, current.Operation.Action); reason != c.NoFailure {
		return o.block(reason)
	}
	if o.phase == Blocked || o.phase == NotExecuted || o.phase == Confirmed {
		return o
	}
	switch caps.Permissions[c.OperationRead] {
	case c.Denied:
		return o.block(c.PermissionDenied)
	case c.Allowed:
	default:
		return o.block(c.PermissionUnknown)
	}
	if reader == nil {
		return o.block(c.InvalidRequest)
	}
	if now.Before(o.next) {
		return o
	}
	if ctx.Err() != nil {
		return o.deferRead(now, c.Timeout)
	}
	if !o.instanceOnly && o.taskID != "" && caps.TaskQuery == c.Allowed {
		r := reader.QueryTask(ctx, current.Operation, o.taskID)
		if ctx.Err() != nil {
			return o.deferRead(now, c.Timeout)
		}
		if r.TaskID() != "" && r.TaskID() != o.taskID {
			return o.block(c.Conflict)
		}
		switch r.Outcome() {
		case c.Accepted:
			o.phase, o.reason, o.next, o.failures = PollTask, c.NoFailure, now.Add(pollInterval()), 0
			return o
		case c.Completed:
			o.phase, o.instanceOnly = VerifyInstance, true
		case c.Rejected:
			// Failure of a read does not reject the original operation.
			return o.block(r.Reason())
		default:
			switch r.Reason() {
			case c.NotFound, c.Unsupported:
				// Poll the resource from here on. Retain the ID for diagnostics.
				o.instanceOnly = true
			case c.NoFailure, c.Timeout, c.TransportFailure:
				// An inconclusive poll can still be recovered by protected identity.
			case c.RateLimited:
				return o.deferRead(now, r.Reason())
			default:
				return o.block(r.Reason())
			}
		}
	}
	instances, reason := reader.LookupVM(ctx, current.Operation.Binding)
	if ctx.Err() != nil {
		return o.deferRead(now, c.Timeout)
	}
	return o.evaluate(instances, reason, now)
}

func (o Observation) evaluate(instances []c.Instance, reason c.Reason, now time.Time) Observation {
	if len(instances) > 1 || (len(instances) > 0 && reason != c.NoFailure) {
		return o.block(c.Conflict)
	}
	switch reason {
	case c.NoFailure:
	case c.NotFound, c.Timeout, c.TransportFailure, c.RateLimited:
		return o.deferRead(now, reason)
	default:
		return o.block(reason)
	}
	if len(instances) == 0 {
		return o.deferRead(now, c.NotFound)
	}
	vm := instances[0]
	if vm.Binding != o.intent.Operation.Binding || !vm.Protected {
		return o.block(c.Conflict)
	}
	switch vm.State {
	case c.NotVisible:
		return o.deferRead(now, c.NotFound)
	case c.Present:
		if o.intent.Operation.Action == c.Retire {
			return o.deferRead(now, c.NoFailure)
		}
		if ip := o.intent.FixedIP; ip != "" && (len(vm.Addresses) != 1 || vm.Addresses[0] != ip) {
			return o.block(c.Conflict)
		}
	case c.InRecycleBin, c.ConfirmedRemoved:
		if o.intent.Operation.Action != c.Retire {
			return o.block(c.Conflict)
		}
	default:
		return o.block(c.InvalidResponse)
	}
	vm.Addresses = slices.Clone(vm.Addresses)
	o.instance, o.phase, o.reason, o.next = vm, Confirmed, c.NoFailure, time.Time{}
	return o
}

func (o Observation) block(reason c.Reason) Observation {
	return Observation{intent: o.intent, taskID: o.taskID, phase: Blocked, reason: reason}
}

// Jitter normal polls over 5–15 seconds. Back off uncertain reads with
// saturation so elapsed time or counter overflow cannot trigger a retry.
func pollInterval() time.Duration { return 5*time.Second + rand.N(10*time.Second) }

func (o Observation) deferRead(now time.Time, reason c.Reason) Observation {
	o.phase, o.reason = Uncertain, reason
	o.next = now.Add((10 * time.Second << o.failures) + rand.N(5*time.Second))
	o.failures = min(o.failures+1, 5)
	return o
}
