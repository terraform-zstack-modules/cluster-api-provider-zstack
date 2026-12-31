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

// Package cleanup publishes independent authorization and fresh authenticated
// observations. It cannot issue cloud removal, isolation or maintenance writes.
package cleanup

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/hostverify"
	nv "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/nodeverify"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

var (
	ErrDenied   = errors.New("CleanupPublicationDenied")
	ErrUnknown  = errors.New("CleanupObservationUnavailable")
	ErrConflict = errors.New("CleanupPublicationConflict")
	ErrCapacity = errors.New("CleanupVolumeFull")
	id          = regexp.MustCompile("^[a-f0-9]{32}$")
)

// Policy is authoritative management state. The issuer verifies active
// leases, original receipt, approved maintenance and isolation evidence.
// Change Grant.Revision on any rebind, revocation, boot or session change.
type Policy struct {
	Grant                                                            nv.Grant
	ServerVersion, Method                                            string
	ValidUntil                                                       time.Time
	AllowRemove, AllowIsolate, Cancel                                bool
	MaintenanceApproved, StopStartVerified                           bool
	PreviousBootID                                                   string
	IsolationAccepted, Isolated, DeliveryStopped, CredentialsInvalid bool
}

// Publisher requires an uncached client restricted to the protected Secret
// and original infrastructure objects. Resolve never reads its own output.
type Publisher struct {
	API       client.Client
	Namespace string
	SecretUID types.UID
	Resolve   func(context.Context, nv.Target) (Policy, error)
	Verifier  *nv.Client
}

func (p Publisher) policy(ctx context.Context, t nv.Target, readOnly bool) (Policy, error) {
	if p.API == nil || p.Resolve == nil || p.Namespace == "" || p.SecretUID == "" || p.Namespace == t.Infrastructure.Namespace || ctx.Err() != nil {
		return Policy{}, ErrDenied
	}
	policy, err := p.Resolve(ctx, t)
	if err != nil || !policy.valid(t) || !p.claimed(ctx, policy, readOnly) || ctx.Err() != nil {
		return Policy{}, ErrDenied
	}
	return policy, nil
}

func allowedAccess(platform c.Platform, access string) bool {
	return access == "Gateway" || platform == c.Cloud && access == "Native"
}

func (p Policy) valid(t nv.Target) bool {
	g := p.Grant
	s := t.Subject
	d := s.Delivery
	b := d.Create.Binding
	now := time.Now()
	if g.Target != t || t.Infrastructure.Name == "" || t.Infrastructure.Namespace != b.Scope.Namespace ||
		g.Operation != d.Create || d.Create.Check(b.Scope, c.Create) != c.NoFailure || !hostverify.Completed(g.Operation, g.Receipt) ||
		g.OriginalTaskID != g.Receipt.TaskID() || !d.Version.Valid() || !g.FullRead || g.SystemUID == "" || strings.TrimSpace(g.Revision) == "" ||
		s.MachineInfrastructureUID == "" || s.NodeUID == "" || !wire.ValidBoot(s.BootID) || !now.Before(p.ValidUntil) || !now.Before(g.ValidUntil) ||
		!c.CleanupCompatible(b.Scope.Platform, p.ServerVersion, p.Method) || !allowedAccess(b.Scope.Platform, g.Access) {
		return false
	}
	for _, value := range []string{b.VMUUID, d.Create.ID, s.Account, s.TagUUID, d.NetworkID, d.ImageID} {
		if !id.MatchString(value) || strings.Trim(value, "0") == "" {
			return false
		}
	}
	return (g.Mode == nv.Registered || g.Mode == nv.Pinned || g.Mode == nv.Enhanced) &&
		s.TagUUID != b.VMUUID && s.TagUUID != d.Create.ID && (!p.StopStartVerified ||
		p.MaintenanceApproved && wire.ValidBoot(p.PreviousBootID) && p.PreviousBootID != s.BootID)
}

func (p Publisher) claimed(ctx context.Context, policy Policy, readOnly bool) bool {
	g := policy.Grant
	s := g.Target.Subject
	d := s.Delivery
	var z infra.ZStackMachine
	if p.API.Get(ctx, g.Target.Infrastructure, &z) != nil || z.UID != s.MachineInfrastructureUID ||
		z.DeletionTimestamp != nil && (!readOnly || !policy.Cancel) || z.Annotations[infra.NodeUIDAnnotation] != string(s.NodeUID) {
		return false
	}
	record, err := vm.ReadCreateRecord(&z)
	return err == nil && record.State == vm.Claimed && record.Intent.Operation == d.Create && record.Delivery == d.Version &&
		record.Parameters == z.Spec.MachineParameters && record.Parameters.NetworkID == d.NetworkID && record.Parameters.ImageID == d.ImageID &&
		g.ConnectionSecret != "" && record.ConnectionSecret == g.ConnectionSecret
}

func (p Policy) authorization(ticket string) reg.CleanupFiles {
	g := p.Grant
	s := g.Target.Subject
	var files reg.CleanupFiles
	a := &files.Grant
	a.Ref = reg.CleanupReference{Delivery: s.Delivery, MachineInfrastructureUID: s.MachineInfrastructureUID, Account: s.Account, TagUUID: s.TagUUID, Access: g.Access, Method: p.Method}
	a.NodeUID, a.ValidUntil = s.NodeUID, p.ValidUntil.UTC()
	if g.ValidUntil.Before(a.ValidUntil) {
		a.ValidUntil = g.ValidUntil.UTC()
	}
	a.FullRead, a.AllowRemove, a.AllowIsolate, a.Cancel, a.MaintenanceApproved = g.FullRead, p.AllowRemove, p.AllowIsolate, p.Cancel, p.MaintenanceApproved
	a.Assurance = reg.CleanupAssurance{Mode: string(g.Mode), BootID: s.BootID, Revision: g.Revision, CollectionID: ticket}
	return files
}

func channel(state vm.CopyState) string {
	switch state {
	case vm.CopyReadable:
		return wire.Present
	case vm.CopyUnreadable:
		return wire.Absent
	default:
		return ""
	}
}

func (p Policy) files(ticket string, o nv.Observation, start time.Time) (reg.CleanupFiles, error) {
	f := p.authorization(ticket)
	g := p.Grant
	now := time.Now()
	if o.Subject != g.Target.Subject || o.Mode != g.Mode || o.Revision != g.Revision || !id.MatchString(o.AuditID) ||
		o.ObservedAt.Before(start) || o.ObservedAt.After(now) || !now.Before(o.ValidUntil) || o.ValidUntil.Sub(o.ObservedAt) > wire.MaxAge ||
		channel(o.Platform) == "" || channel(o.Guest) == "" || o.Guest == vm.CopyUnreadable && p.Method == "StopStart" && !p.StopStartVerified {
		return reg.CleanupFiles{}, ErrUnknown
	}
	switch o.Outcome {
	case wire.Pending, wire.Consumed, wire.Expired, wire.Failed:
	default:
		return reg.CleanupFiles{}, ErrUnknown
	}
	guest := &f.Guest
	guest.Ref, guest.NodeUID, guest.Assurance = f.Grant.Ref, f.Grant.NodeUID, f.Grant.Assurance
	guest.AuditID, guest.Outcome, guest.Protected = o.AuditID, o.Outcome, true
	guest.PlatformChannel, guest.OriginalChannel = channel(o.Platform), channel(o.Guest)
	guest.ObservedAt, guest.ValidUntil = o.ObservedAt.UTC(), o.ValidUntil.UTC()
	if f.Grant.ValidUntil.Before(guest.ValidUntil) {
		guest.ValidUntil = f.Grant.ValidUntil
	}
	guest.IsolationAccepted, guest.Isolated = p.IsolationAccepted, p.Isolated
	guest.DeliveryStopped, guest.CredentialsInvalid = p.DeliveryStopped, p.CredentialsInvalid
	guest.StopStartVerified = p.StopStartVerified
	return f, nil
}

// Publish always collects a new challenge. Success means the files were
// published, never that cleanup succeeded. The VM service owns that decision.
func (p Publisher) Publish(ctx context.Context, t nv.Target) error {
	if p.Verifier == nil {
		return ErrDenied
	}
	return p.publish(ctx, t, p.Verifier.Collect)
}

func (p Publisher) publish(ctx context.Context, t nv.Target, collect func(context.Context, nv.Target) (nv.Observation, error)) error {
	policy, err := p.policy(ctx, t, false)
	if err != nil {
		return err
	}
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	ticket := hex.EncodeToString(raw[:])
	if err = p.change(ctx, policy, ticket, nil); err != nil {
		return err
	}
	start := time.Now()
	o, err := collect(ctx, t)
	if err != nil {
		if cause := Failure(err); cause != nil {
			return errors.Join(ErrUnknown, cause)
		}
		return ErrUnknown
	}
	files, err := policy.files(ticket, o, start)
	if err != nil {
		return err
	}
	return p.change(ctx, policy, ticket, &files)
}

// Failure discards arbitrary error text and returns only a fixed public
// classification. The diagnostic is never evidence of cleanup or authority.
func Failure(err error) error {
	for _, known := range []error{attestation.ErrBinding, attestation.ErrGrant, attestation.ErrGuest, attestation.ErrPlatform, attestation.ErrBusy, attestation.ErrReplay, ErrConflict, ErrCapacity, ErrDenied, ErrUnknown} {
		if errors.Is(err, known) {
			return known
		}
	}
	return nil
}
