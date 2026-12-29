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

// Package contracts defines the in-process boundary between the provider's
// services and project-scoped SDK adapters. These are not Kubernetes API types.
package contracts

import (
	"bytes"
	"context"
	"strings"
)

type Platform string

const (
	Cloud  Platform = "cloud"
	ZSvirt Platform = "zsvirt"
)

// Scope is stable across credential rotations. Session caches must additionally
// isolate tenant, endpoint, CA and credential revisions.
type Scope struct {
	Platform     Platform
	Namespace    string
	ConnectionID string
	Project      string
}

// Binding is persisted before submission and checked against protected platform
// evidence. Names, addresses and user-editable tags do not establish ownership.
type Binding struct {
	Scope      Scope
	ClusterUID string
	MachineUID string
	VMUUID     string
}

type Action uint8

const (
	Create Action = iota + 1
	Retire
)

// Operation identifies one intent, even before a platform job ID exists.
type Operation struct {
	Binding Binding
	Action  Action
	ID      string
}

// Check rejects incomplete or misrouted operations. The session's scope must
// come from the authenticated connection, never from the request itself.
func (op Operation) Check(session Scope, action Action) Reason {
	b := op.Binding
	if b.Scope != session {
		return ScopeMismatch
	}
	if session.Platform != Cloud && session.Platform != ZSvirt ||
		op.Action != action || (action != Create && action != Retire) {
		return InvalidRequest
	}
	for _, id := range []string{session.Namespace, session.ConnectionID, session.Project,
		b.ClusterUID, b.MachineUID, b.VMUUID, op.ID} {
		if strings.TrimSpace(id) == "" {
			return InvalidRequest
		}
	}
	return NoFailure
}

// Bootstrap holds the original bytes for one VM. Only the SDK adapter encodes them.
type Bootstrap struct{ raw []byte }

func NewBootstrap(raw []byte) Bootstrap { return Bootstrap{raw: bytes.Clone(raw)} }
func (b Bootstrap) Bytes() []byte       { return bytes.Clone(b.raw) }
func (Bootstrap) String() string        { return "[redacted]" }
func (Bootstrap) GoString() string      { return "[redacted]" }

type CreateRequest struct {
	Operation   Operation
	Name        string
	ImageID     string
	NetworkID   string
	OfferingID  string // Mutually exclusive with explicit CPU and MemoryBytes.
	CPU         int    // Number of virtual CPUs.
	MemoryBytes int64  // Guest memory in bytes.
	RootDiskGiB int64
	FixedIP     string
	Bootstrap   Bootstrap `json:"-"`
}

// Capabilities describes the authenticated project and selected network.
// Zero values mean unverified. No permission may be inferred from SDK support.
type Capabilities struct {
	Scope             Scope
	NetworkID         string
	Permissions       map[Permission]Decision
	Network           Decision
	BootstrapDelivery Decision
	TaskQuery         Decision // Detached polling by job ID, independent of synchronous SDK waits.
	MaxBootstrapBytes int
}

type Decision uint8

const (
	Unverified Decision = iota
	Allowed
	Denied
)

// Permission names match the logical grants in docs/design/connection.md.
type Permission string

const (
	ScopeRead        Permission = "scope.read"
	CatalogUse       Permission = "catalog.use"
	BootstrapDeliver Permission = "bootstrap.deliver"
	VMCreate         Permission = "vm.create"
	OperationRead    Permission = "operation.read"
	VMRetire         Permission = "vm.retire"
)

// CheckCreate validates the minimum resolved request against a trusted
// capability snapshot. The VM service must also verify persistence and ownership.
func (c Capabilities) CheckCreate(req CreateRequest) Reason {
	if reason := req.Operation.Check(c.Scope, Create); reason != NoFailure {
		return reason
	}
	if strings.TrimSpace(req.NetworkID) == "" || strings.TrimSpace(req.ImageID) == "" || strings.TrimSpace(req.Name) == "" ||
		req.RootDiskGiB <= 0 || len(req.Bootstrap.raw) == 0 {
		return InvalidRequest
	}
	if req.OfferingID == "" {
		if req.CPU <= 0 || req.MemoryBytes <= 0 {
			return InvalidRequest
		}
	} else if strings.TrimSpace(req.OfferingID) == "" || req.CPU != 0 || req.MemoryBytes != 0 {
		return InvalidRequest
	}
	if req.NetworkID != c.NetworkID {
		return ScopeMismatch
	}
	for _, grant := range [...]Permission{ScopeRead, CatalogUse, BootstrapDeliver, VMCreate, OperationRead, VMRetire} {
		switch c.Permissions[grant] {
		case Allowed:
		case Denied:
			return PermissionDenied
		default:
			return PermissionUnknown
		}
	}
	if c.Network != Allowed || c.BootstrapDelivery != Allowed || c.MaxBootstrapBytes <= 0 {
		return Unsupported
	}
	if len(req.Bootstrap.raw) > c.MaxBootstrapBytes {
		return InvalidRequest
	}
	return NoFailure
}

type InstanceState uint8

const (
	NotVisible InstanceState = iota // A negative or incomplete read is not proof of removal.
	Present
	InRecycleBin
	ConfirmedRemoved
)

type Instance struct {
	Binding   Binding
	Protected bool // Ownership backed by protected platform evidence.
	Addresses []string
	State     InstanceState
	Running   bool // Present also includes stopped VMs. Only an explicit running observation sets this.
}

// Observer has no mutation methods. A missing job requires reading the original
// binding. Zero or multiple candidates must remain distinguishable to callers.
type Observer interface {
	QueryTask(ctx context.Context, op Operation, taskID string) Receipt
	LookupVM(ctx context.Context, binding Binding) ([]Instance, Reason)
}

// Compute submits one VM at most once per call. Adapters must not automatically
// resubmit writes on transport errors.
type Compute interface {
	Observer
	Capabilities(ctx context.Context, scope Scope, networkID string) (Capabilities, Reason)
	CreateVM(ctx context.Context, req CreateRequest) Receipt
}

// Retirer can request normal policy-based destruction only. There is no
// operation to expunge a VM or delete an external disk.
type Retirer interface {
	RetireVM(ctx context.Context, op Operation) Receipt
}

// RecycleTarget is a single verified VM with its one dedicated root disk.
// Unknown or incomplete inventories must not produce a target.
type RecycleTarget struct {
	Binding                 Binding
	State                   InstanceState
	RootVolumeUUID, ImageID string
}

// Recycler separates deletion inventory from creation-time IP reservations.
// InspectRetirement never relies on the continued existence of the first host.
type Recycler interface {
	Retirer
	InspectRetirement(context.Context, Binding) (RecycleTarget, Reason)
}
