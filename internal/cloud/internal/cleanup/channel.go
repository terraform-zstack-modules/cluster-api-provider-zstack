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

// Package cleanup implements the common checks for the two userdata tag APIs.
package cleanup

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

var (
	errUnavailable = errors.New("BootstrapCleanupUnverified")
	errDenied      = errors.New("BootstrapCleanupDenied")
	errUncertain   = errors.New("BootstrapRemovalUnconfirmed")
	id             = regexp.MustCompile("^[0-9a-f]{32}$")
)

// Grant comes from an independent protected create receipt and current policy.
// TagUUID must be pinned to this exact issuance before any cleanup. FullRead
// requires verified, unfiltered tag visibility, not merely a successful GET.
// Access attests either a credential-isolating Gateway or independently
// verified native tenant isolation on Cloud. ZSvirt requires the Gateway.
type Grant struct {
	Delivery                                    vm.Delivery
	Account, ConnectionSecret, TagUUID, Access  string
	ValidUntil                                  time.Time
	NodeUID                                     types.UID
	FullRead, AllowRemove, AllowIsolate, Cancel bool
}

// Guest is the authenticated, out-of-band reader of the original channel.
// It must bind fresh completion and readback to the exact delivery and node.
// An inaccessible VM or metadata service is not evidence of removal.
// Isolate must stop delivery, fence the VM and arrange credential invalidation.
type Guest interface {
	Read(context.Context, vm.Delivery) (vm.CleanupEvidence, error)
	Isolate(context.Context, vm.Delivery) error
}

type Controls struct {
	Resolve func(context.Context, vm.Delivery) (Grant, error)
	Guest   Guest
}

// Backend lives only inside one authenticated session loan.
type Backend struct {
	Account string
	Delete  func(context.Context, string, string) error
	Owner   func(context.Context, c.Binding) c.Reason
	Call    func(context.Context, string, string, any, any) c.Reason
}

type Channel struct {
	Platform c.Platform
	Pool     *identity.Pool
	Controls Controls
	Borrow   func(c.Compute) Backend
}

func validID(value string) bool { return id.MatchString(value) && strings.Trim(value, "0") != "" }

func (ch Channel) resolve(ctx context.Context, d vm.Delivery) (Grant, error) {
	b := d.Create.Binding
	if ctx.Err() != nil || ch.Controls.Resolve == nil || ch.Controls.Guest == nil || ch.Pool == nil ||
		ch.Borrow == nil || b.Scope.Platform != ch.Platform || !d.Version.Valid() ||
		d.Create.Check(b.Scope, c.Create) != c.NoFailure || !validID(b.VMUUID) ||
		!validID(d.Create.ID) || !validID(d.NetworkID) || !validID(d.ImageID) {
		return Grant{}, errDenied
	}
	g, err := ch.Controls.Resolve(ctx, d)
	if err != nil || g.Delivery != d || !g.FullRead ||
		(g.Access != gatewayAccess && (g.Access != "Native" || ch.Platform != c.Cloud)) ||
		g.ConnectionSecret == "" || !validID(g.Account) ||
		!validID(g.TagUUID) || g.TagUUID == b.VMUUID || g.TagUUID == d.Create.ID || !time.Now().Before(g.ValidUntil) || ctx.Err() != nil {
		return Grant{}, errDenied
	}
	return g, nil
}

const gatewayAccess = "Gateway"

type action uint8

const (
	inspect action = iota
	isolate
	remove
)

func (ch Channel) Inspect(ctx context.Context, d vm.Delivery) (vm.CleanupEvidence, error) {
	return ch.run(ctx, d, inspect)
}
func (ch Channel) Isolate(ctx context.Context, d vm.Delivery) error {
	_, err := ch.run(ctx, d, isolate)
	return err
}
func (ch Channel) Revoke(ctx context.Context, d vm.Delivery) error {
	_, err := ch.run(ctx, d, remove)
	return err
}

func permitted(g Grant, e vm.CleanupEvidence, a action) bool {
	failed := g.Cancel || e.Outcome == vm.BootstrapFailed || e.Outcome == vm.BootstrapCredentialExpired
	switch a {
	case inspect:
		return true
	case isolate:
		return failed && g.AllowIsolate
	default:
		if !g.AllowRemove {
			return false
		}
		if failed {
			return e.Isolated && e.DeliveryStopped
		}
		return e.Outcome == vm.BootstrapConsumed && g.NodeUID != "" && e.NodeUID == g.NodeUID
	}
}

// projectedTag exposes no generic SDK call. The Gateway independently checks
// owner, image, account, network, unique tag and the exact action permission.
type projectedTag interface {
	BootstrapTag(context.Context, vm.Delivery, string, string, bool) (vm.CopyState, error)
}

// Only a controlled forward removal can prove a skipped write. A generic
// error even on the preliminary read can include an unconfirmed logout.
func skippedRemoval(a action, g Grant, outcome vm.BootstrapOutcome, state vm.CopyState, err error) bool {
	return a == remove && g.Access == gatewayAccess && !g.Cancel && outcome == vm.BootstrapConsumed &&
		state == vm.CopyUnknown && err == vm.ErrRemovalNotAttempted
}

func (ch Channel) run(ctx context.Context, d vm.Delivery, a action) (vm.CleanupEvidence, error) {
	var none vm.CleanupEvidence
	g, err := ch.resolve(ctx, d)
	if err != nil {
		return none, err
	}
	guest, err := ch.Controls.Guest.Read(ctx, d)
	if err != nil || guest.Delivery != d || !guest.Protected || guest.Guest > vm.CopyUnreadable ||
		guest.Outcome > vm.BootstrapCredentialExpired || !permitted(g, guest, a) {
		return none, errUnavailable
	}
	scope := d.Create.Binding.Scope
	req := identity.Request{Namespace: scope.Namespace, Platform: scope.Platform, Project: scope.Project,
		NetworkID:        d.NetworkID,
		ConnectionSecret: client.ObjectKey{Namespace: scope.Namespace, Name: g.ConnectionSecret}, Bound: &scope}
	// Keep errors and tag text inside this boundary. The guest cannot assert
	// anything about the platform read or authorize its own deletion.
	if g.Cancel {
		guest.Outcome = vm.BootstrapFailed
	}
	if guest.Outcome == vm.BootstrapConsumed && (guest.NodeUID == "" || guest.NodeUID != g.NodeUID) {
		return none, errUnavailable
	}
	guest.Platform = vm.CopyUnknown
	opErr := errUnavailable
	err = ch.Pool.WithSession(ctx, req, func(ctx context.Context, compute c.Compute) {
		backend := ch.Borrow(compute)
		var notAttempted bool
		if remote, ok := compute.(projectedTag); ok {
			if g.Access != gatewayAccess {
				return
			}
			state, e := remote.BootstrapTag(ctx, d, g.Account, g.TagUUID, false)
			if skippedRemoval(a, g, guest.Outcome, state, e) {
				opErr = vm.ErrRemovalNotAttempted
				return
			}
			if e != nil || (state != vm.CopyReadable && state != vm.CopyUnreadable) {
				return
			}
			guest.Platform = state
			backend = Backend{Delete: func(ctx context.Context, tag, _ string) error {
				reply, e := remote.BootstrapTag(ctx, d, g.Account, tag, true)
				notAttempted = skippedRemoval(a, g, guest.Outcome, reply, e)
				return e
			}}
		} else {
			if backend.Account != g.Account || backend.Owner == nil || backend.Call == nil {
				return
			}
			guest.Platform = backend.read(ctx, g)
		}
		if guest.Platform == vm.CopyUnknown {
			return
		}
		current, err := ch.resolve(ctx, d)
		if err != nil || current != g {
			return
		}
		opErr = backend.apply(ctx, ch.Controls.Guest, g, guest, a)
		if notAttempted {
			opErr = vm.ErrRemovalNotAttempted
		}
	})
	if err != nil {
		return none, errUnavailable
	}
	if opErr != nil {
		return none, opErr
	}
	return guest, nil
}

func (b Backend) apply(ctx context.Context, guest Guest, g Grant, e vm.CleanupEvidence, a action) error {
	switch a {
	case isolate:
		if guest.Isolate(ctx, g.Delivery) != nil {
			return errUncertain
		}
	case remove:
		if e.Platform == vm.CopyUnreadable {
			if e.Guest != vm.CopyUnreadable {
				return errUncertain
			}
			return nil
		}
		// Both SDKs use v1/tags/<uuid>. Never delete by resource or label.
		if b.Delete == nil || b.Delete(ctx, g.TagUUID, g.Delivery.Create.ID) != nil {
			return errUncertain
		}
	}
	return nil
}

type machine struct {
	UUID, ImageUUID, State string
	VMNics                 []struct{ VMInstanceUUID, L3NetworkUUID string }
}

func (b Backend) read(ctx context.Context, g Grant) vm.CopyState {
	d := g.Delivery
	binding := d.Create.Binding
	vmID := binding.VMUUID
	var v struct {
		Inventories []machine
		Total       *int
	}
	if b.Call(ctx, http.MethodGet, query("vm-instances", "uuid="+vmID), nil, &v) != c.NoFailure ||
		len(v.Inventories) != 1 || v.Total == nil || *v.Total != 1 {
		return vm.CopyUnknown
	}
	m := v.Inventories[0]
	if m.UUID != vmID || m.ImageUUID != d.ImageID || (m.State != "Running" && m.State != "Stopped") ||
		len(m.VMNics) != 1 || m.VMNics[0].VMInstanceUUID != vmID || m.VMNics[0].L3NetworkUUID != d.NetworkID ||
		b.Owner(ctx, binding) != c.NoFailure {
		return vm.CopyUnknown
	}
	byVM := b.tags(ctx, g, "resourceUuid="+vmID, false)
	if byVM == vm.CopyUnknown || b.tags(ctx, g, "uuid="+g.TagUUID, true) != byVM {
		return vm.CopyUnknown
	}
	return byVM
}

func query(path, filter string) string {
	return path + "?" + url.Values{"q": {filter}, "replyWithCount": {"true"}, "limit": {"100"}}.Encode()
}

type tag struct {
	UUID, ResourceUUID, ResourceType, Type, Tag string
	Inherent                                    *bool
}

func (tag) String() string   { return "[redacted]" }
func (tag) GoString() string { return "[redacted]" }

func (b Backend) tags(ctx context.Context, g Grant, filter string, exact bool) vm.CopyState {
	var page struct {
		Inventories []tag
		Total       *int
	}
	if b.Call(ctx, http.MethodGet, query("system-tags", filter), nil, &page) != c.NoFailure ||
		page.Total == nil || page.Inventories == nil || *page.Total != len(page.Inventories) ||
		len(page.Inventories) >= 100 || exact && len(page.Inventories) > 1 {
		return vm.CopyUnknown
	}
	state := vm.CopyUnreadable
	for _, row := range page.Inventories {
		if row.ResourceUUID != g.Delivery.Create.Binding.VMUUID || row.ResourceType != "VmInstanceVO" ||
			row.Type != "System" || !validID(row.UUID) || row.Tag == "" {
			return vm.CopyUnknown
		}
		if !strings.HasPrefix(row.Tag, "userdata::") {
			if exact || row.UUID == g.TagUUID || strings.HasPrefix(strings.ToLower(strings.TrimSpace(row.Tag)), "userdata") {
				return vm.CopyUnknown
			}
			continue
		}
		if state == vm.CopyReadable || row.UUID != g.TagUUID ||
			row.Inherent == nil || *row.Inherent || row.Tag == "userdata::" {
			return vm.CopyUnknown
		}
		state = vm.CopyReadable
	}
	return state
}
