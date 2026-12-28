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
	"errors"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/task"
)

var (
	ErrCreateRecord   = errors.New("CreateRecordUnavailable")
	ErrCreateConflict = errors.New("CreateClaimConflict")
	ErrCreateInput    = errors.New("CreateInputMismatch")
)

type CreateState uint8

const (
	// Prepared is an explicit controller decision for a new, finalized machine.
	// A missing record or empty status must never produce this state.
	Prepared CreateState = iota + 1
	// Claimed includes lost acknowledgements, successful creates and restarts.
	// This state authorizes observation only, even after an empty lookup.
	Claimed
	// Rejected requires a proven local abort or a direct non-execution receipt.
	Rejected
)

// CreateRecord pins all non-secret create inputs to the protected intent.
// Revision is an opaque optimistic-lock token, independent of the task ID.
type CreateRecord struct {
	Intent           task.Intent
	Parameters       infrav1.MachineParameters
	ConnectionSecret string
	State            CreateState
	Delivery         DeliveryVersion `json:",omitzero"`
	Revision         string
}

// CreateJournal is implemented by the controller. Load must perform an
// uncached, authorized read. CompareAndSwap checks the exact prior record,
// target UIDs, finalizer and deletion fence, changes State and the issuance reference and returns
// the committed revision. A loser or uncertain write must return an error.
// No transition can be authorized from a status field or a negative lookup.
type CreateJournal interface {
	Load(context.Context, identity.BindingTarget) (CreateRecord, error)
	CompareAndSwap(context.Context, identity.BindingTarget, CreateRecord, CreateState, DeliveryVersion) (string, error)
}

type Provisioner struct {
	// AuthorizeCreate applies current write-only policy. A refusal must not
	// prevent observing previously submitted work or retiring the instance.
	AuthorizeCreate func(context.Context, c.Binding) c.Decision
	Bindings        identity.BindingStore
	Sessions        *identity.Pool
	Bootstrap       BootstrapSource
	Journal         CreateJournal
	Now             func() time.Time
}

// ProvisionResult never retains bootstrap data. A successful submission still
// requires task/instance verification before reporting initialization.
type ProvisionResult struct {
	Observation task.Observation
	Submitted   bool
	Validity    BootstrapValidity
}

func (p Provisioner) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// Provision advances one persisted intent. Use a task ID only as a hint from
// this intent's last receipt. Schedule further reads at Observation.NextCheck.
func (p Provisioner) Provision(ctx context.Context, target identity.BindingTarget, taskID string) (ProvisionResult, error) {
	var result ProvisionResult
	if p.Journal == nil || p.Sessions == nil {
		return result, ErrCreateRecord
	}
	op, err := p.Bindings.Read(ctx, target)
	if err != nil {
		return result, err
	}
	record, err := p.Journal.Load(ctx, target)
	if err != nil || record.Revision == "" {
		return result, ErrCreateRecord
	}
	if op != record.Intent.Operation || !validName(record.ConnectionSecret) ||
		(record.State != Prepared && record.State != Claimed && record.State != Rejected) {
		return result, ErrCreateInput
	}
	machine, observed, err := p.machine(ctx, target, record)
	if err != nil {
		return result, err
	}
	attempt := createAttempt{target: target, record: record, machine: machine}
	var absent bool
	var caps c.Capabilities
	err = p.withClient(ctx, attempt, func(ctx context.Context, compute c.Compute, current c.Capabilities) error {
		caps = current
		probe := &lookupProbe{Observer: compute}
		result.Observation = task.Resume(record.Intent, taskID).Observe(ctx, probe, current, record.Intent, p.now())
		absent = probe.empty
		return nil
	})
	if err != nil || record.State == Claimed {
		return result, err
	}
	// Seal an existing instance or prior submission evidence. Never let a
	// temporary visibility gap on the next reconcile reopen the write gate.
	if observed || taskID != "" || result.Observation.Phase() == task.Confirmed {
		_, err = p.transition(ctx, attempt, Claimed)
		return result, err
	}
	if !absent || result.Observation.Phase() != task.Uncertain || result.Observation.Reason() != c.NotFound {
		return result, nil
	}

	// Reject local input failures before consuming the durable write permit.
	err = p.Bindings.WithCreateBinding(ctx, target, op, func(ctx context.Context, _ c.Operation) error {
		return p.withRequest(ctx, attempt, caps, func(_ c.CreateRequest, _ BootstrapValidity, v DeliveryVersion) error {
			attempt.delivery = v
			return nil
		})
	})
	if err != nil {
		return result, err
	}
	attempt.record, err = p.transition(ctx, attempt, Claimed)
	if err != nil {
		return result, err
	}

	// The CAS can advance ZStackMachine.resourceVersion. Reenter all live
	// guards after it, without holding a session across the CAS or nesting loans.
	result, err = p.submit(ctx, attempt)
	// Only the stack that committed and read back this exact claim can prove
	// a local abort. Never infer it from lost CAS responses or crash recovery.
	localAbort := !result.Submitted && err != nil && !errors.Is(err, ErrCreateConflict) &&
		!errors.Is(err, ErrCreateInput) && !errors.Is(err, identity.ErrBindingConflict)
	if localAbort || (result.Submitted && result.Observation.Phase() == task.NotExecuted) {
		if _, releaseErr := p.transition(ctx, attempt, Rejected); releaseErr != nil {
			return result, releaseErr
		}
	}
	return result, err
}

// An observer's NotVisible instance is not an empty result. Even a genuinely
// empty result can only be used alongside a separate durable write permit.
type lookupProbe struct {
	c.Observer
	empty bool
}

func (p *lookupProbe) LookupVM(ctx context.Context, b c.Binding) ([]c.Instance, c.Reason) {
	items, reason := p.Observer.LookupVM(ctx, b)
	p.empty = len(items) == 0 && (reason == c.NotFound || reason == c.NoFailure)
	return items, reason
}

type createAttempt struct {
	target   identity.BindingTarget
	record   CreateRecord
	delivery DeliveryVersion
	machine  client.ObjectKey
}

func (p Provisioner) transition(ctx context.Context, a createAttempt, state CreateState) (CreateRecord, error) {
	var delivery DeliveryVersion
	if state == Claimed {
		delivery = a.delivery
	}
	revision, err := p.Journal.CompareAndSwap(ctx, a.target, a.record, state, delivery)
	if err != nil || revision == "" || revision == a.record.Revision {
		return CreateRecord{}, ErrCreateConflict
	}
	want := a.record
	want.State, want.Revision, want.Delivery = state, revision, delivery
	saved, err := p.Journal.Load(ctx, a.target)
	if err != nil || saved != want {
		return CreateRecord{}, ErrCreateConflict
	}
	return saved, nil
}

func (p Provisioner) machine(ctx context.Context, target identity.BindingTarget, r CreateRecord) (client.ObjectKey, bool, error) {
	var vm infrav1.ZStackMachine
	if p.Bindings.Reader.Get(ctx, target.Key, &vm) != nil {
		return client.ObjectKey{}, false, ErrCreateRecord
	}
	owner := metav1.GetControllerOf(&vm)
	if client.ObjectKeyFromObject(&vm) != target.Key || vm.UID != target.InfrastructureUID || owner == nil || owner.UID != target.MachineUID ||
		vm.Spec.MachineParameters != r.Parameters || vm.DeletionTimestamp != nil {
		return client.ObjectKey{}, false, ErrCreateInput
	}
	// A matching ID with no task is also used for a locally rejected attempt.
	// Only the journal can distinguish that from an uncertain submission.
	receipt := vm.Status.Operation
	observed := vm.Spec.ProviderID != "" || vm.Status.VMUUID != "" ||
		(receipt != nil && (receipt.ID != r.Intent.Operation.ID || receipt.TaskID != "")) ||
		(vm.Status.Initialization.Provisioned != nil && *vm.Status.Initialization.Provisioned)
	return client.ObjectKey{Namespace: vm.Namespace, Name: owner.Name}, observed, nil
}

func (p Provisioner) withClient(ctx context.Context, a createAttempt, run func(context.Context, c.Compute, c.Capabilities) error) error {
	scope := a.target.Scope
	req := identity.Request{
		Namespace: scope.Namespace, Platform: scope.Platform, Project: scope.Project, NetworkID: a.record.Parameters.NetworkID,
		ConnectionSecret: client.ObjectKey{Namespace: scope.Namespace, Name: a.record.ConnectionSecret}, Bound: &scope,
	}
	var callErr error
	err := p.Sessions.WithSession(ctx, req, func(ctx context.Context, compute c.Compute) {
		caps, reason := compute.Capabilities(ctx, scope, req.NetworkID)
		if reason != c.NoFailure || caps.Scope != scope || caps.NetworkID != req.NetworkID {
			callErr = ErrBootstrapChannel
			return
		}
		callErr = run(ctx, compute, caps)
	})
	if err != nil {
		return err
	}
	return callErr
}

func (p Provisioner) withRequest(ctx context.Context, a createAttempt, caps c.Capabilities, use func(c.CreateRequest, BootstrapValidity, DeliveryVersion) error) error {
	spec := a.record.Parameters
	op := a.record.Intent.Operation
	if p.AuthorizeCreate != nil && p.AuthorizeCreate(ctx, op.Binding) != c.Allowed {
		return identity.ErrAccessDenied
	}
	var dispatchErr error
	err := p.Bootstrap.withVersion(ctx, op, a.machine, caps, func(data c.Bootstrap, validity BootstrapValidity, v BootstrapVersion) {
		request := c.CreateRequest{
			Operation: op, Name: a.machine.Name, NetworkID: spec.NetworkID, ImageID: spec.ImageID, OfferingID: spec.OfferingID,
			CPU: int(spec.CPU), MemoryBytes: spec.MemoryBytes, RootDiskGiB: spec.RootDiskGiB, FixedIP: a.record.Intent.FixedIP, Bootstrap: data,
		}
		if caps.CheckCreate(request) != c.NoFailure {
			dispatchErr = ErrCreateInput
			return
		}
		dispatchErr = use(request, validity, DeliveryVersion{SecretUID: v.SecretUID, ResourceVersion: v.ResourceVersion, Channel: UserData})
	})
	if err != nil {
		return err
	}
	return dispatchErr
}

func (p Provisioner) submit(ctx context.Context, a createAttempt) (ProvisionResult, error) {
	var result ProvisionResult
	err := p.withClient(ctx, a, func(ctx context.Context, compute c.Compute, caps c.Capabilities) error {
		return p.withRequest(ctx, a, caps, func(req c.CreateRequest, validity BootstrapValidity, delivered DeliveryVersion) error {
			if delivered != a.record.Delivery || !delivered.Valid() {
				return ErrBootstrapChanged
			}
			return p.Bindings.WithCreateBinding(ctx, a.target, a.record.Intent.Operation, func(ctx context.Context, _ c.Operation) error {
				machine, observed, err := p.machine(ctx, a.target, a.record)
				if err != nil || observed || machine != a.machine {
					return ErrCreateInput
				}
				saved, err := p.Journal.Load(ctx, a.target)
				if err != nil || saved != a.record || ctx.Err() != nil {
					return ErrCreateConflict
				}
				if p.AuthorizeCreate != nil && p.AuthorizeCreate(ctx, req.Operation.Binding) != c.Allowed {
					return identity.ErrAccessDenied
				}
				result.Submitted, result.Validity = true, validity
				receipt := compute.CreateVM(ctx, req)
				result.Observation = task.Begin(a.record.Intent, receipt, p.now())
				return nil
			})
		})
	})
	return result, err
}
