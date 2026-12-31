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

	"k8s.io/apimachinery/pkg/types"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

// DeliveryVersion is persisted with the create claim, before dispatch. It is
// never reconstructed from a current Secret, which may have been rotated.
type DeliveryVersion struct {
	SecretUID                types.UID
	ResourceVersion, Channel string
}

const UserData = "UserData"

func (v DeliveryVersion) Valid() bool {
	return v.SecretUID != "" && v.ResourceVersion != "" && v.Channel == UserData
}

// Delivery identifies the one platform copy. No material, hash or CABPK
// mutation capability is supplied to the cleanup channel.
type Delivery struct {
	Create             c.Operation
	Version            DeliveryVersion
	NetworkID, ImageID string
}

type BootstrapOutcome uint8

const (
	BootstrapPending BootstrapOutcome = iota
	BootstrapConsumed
	BootstrapFailed
	BootstrapCredentialExpired
)

type CopyState uint8

const (
	CopyUnknown CopyState = iota
	CopyReadable
	CopyUnreadable
)

// CleanupEvidence must come from independent, authenticated sources. The
// adapter must verify unique, protected ownership and bind terminal guest
// evidence to this issuance. API denial, timeout and absence of the VM do
// not establish that either original channel is unreadable.
type CleanupEvidence struct {
	Delivery                                      Delivery
	Protected                                     bool
	Outcome                                       BootstrapOutcome
	NodeUID                                       types.UID
	DeliveryStopped, Isolated, CredentialsInvalid bool
	Platform, Guest                               CopyState
	AwaitingStopStart                             bool
}

// CleanupChannel rechecks ownership at the point of each idempotent write.
// Isolate stops the old delivery and fences the instance and credentials.
// Revoke only removes the specified platform copy. Never expose raw errors.
type CleanupChannel interface {
	Inspect(context.Context, Delivery) (CleanupEvidence, error)
	Isolate(context.Context, Delivery) error
	Revoke(context.Context, Delivery) error
}

const (
	WaitingForConsumption = "WaitingForConsumption"
	CleanupUnavailable    = "CleanupUnavailable"
	CleanupUnverified     = "CleanupUnverified"
	IsolationPending      = "BootstrapIsolationPending"
	IsolationFailed       = "BootstrapIsolationFailed"
	CleanupPending        = "BootstrapRemovalPending"
	CleanupFailed         = "BootstrapRemovalFailed"
	CleanupConfirmed      = "BootstrapRemovalConfirmed"
)

// ErrRemovalNotAttempted is reserved for adapters that can prove this call
// stopped before the removal write. It cannot authorize another dispatch.
var ErrRemovalNotAttempted = errors.New("bootstrap removal not attempted")

// BootstrapCleanup never uses a previous condition as a write permit. Check
// refreshes the live management fence after potentially slow channel reads.
type BootstrapCleanup struct {
	Channel CleanupChannel
	Check   func(context.Context) bool
}

// Reconcile performs at most one action. Even a successful write requires a
// fresh read on a subsequent reconciliation, including after a lost response.
func (s BootstrapCleanup) Reconcile(ctx context.Context, record CreateRecord, node types.UID, cancel bool) string {
	op := record.Intent.Operation
	if s.Channel == nil || s.Check == nil || record.State != Claimed || !record.Delivery.Valid() ||
		op.Check(op.Binding.Scope, c.Create) != c.NoFailure || record.Parameters.NetworkID == "" || record.Parameters.ImageID == "" || ctx.Err() != nil {
		return CleanupUnavailable
	}
	d := Delivery{Create: op, Version: record.Delivery, ImageID: record.Parameters.ImageID, NetworkID: record.Parameters.NetworkID}
	e, err := s.Channel.Inspect(ctx, d)
	if err != nil || e.Delivery != d || !e.Protected || e.Outcome > BootstrapCredentialExpired ||
		e.Platform > CopyUnreadable || e.Guest > CopyUnreadable ||
		ctx.Err() != nil || !s.Check(ctx) || ctx.Err() != nil {
		return CleanupUnverified
	}
	return s.apply(ctx, e, node, cancel)
}

func (s BootstrapCleanup) apply(ctx context.Context, e CleanupEvidence, node types.UID, cancel bool) string {
	d := e.Delivery
	abandoned := cancel || e.Outcome == BootstrapFailed || e.Outcome == BootstrapCredentialExpired
	if abandoned {
		if !e.Isolated || !e.DeliveryStopped {
			if s.Channel.Isolate(ctx, d) != nil {
				return IsolationFailed
			}
			return IsolationPending
		}
	} else {
		if node == "" || e.Outcome != BootstrapConsumed {
			return WaitingForConsumption
		}
		if node != e.NodeUID {
			return CleanupUnverified
		}
	}
	if e.Platform == CopyUnreadable && e.Guest == CopyUnreadable {
		if abandoned && !e.CredentialsInvalid {
			return IsolationPending
		}
		return CleanupConfirmed
	}
	// A guest can retain the original data until an approved StopStart.
	// Revoke only removes the platform tag. Never target an absent tag
	// or report completion until a fresh read proves both channels absent.
	if !abandoned && e.AwaitingStopStart && e.Platform == CopyUnreadable && e.Guest == CopyReadable {
		return CleanupPending
	}
	if e.Platform != CopyReadable && e.Guest != CopyReadable {
		return CleanupUnverified
	}
	if err := s.Channel.Revoke(ctx, d); err != nil {
		if !abandoned && err == ErrRemovalNotAttempted {
			return CleanupUnverified
		}
		return CleanupFailed
	}
	return CleanupPending
}
