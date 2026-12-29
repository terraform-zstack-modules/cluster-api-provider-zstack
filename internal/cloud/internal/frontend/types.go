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

// Package frontend reconciles individual members of an administrator-owned
// TCP listener. It never creates, changes or releases the listener itself.
package frontend

import (
	"context"
	"time"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
)

type Network struct {
	Type           string
	DHCP, Userdata bool
	Ranges         []network.Range
}

type Inventory interface {
	Network(context.Context, network.Key) (Network, c.Reason)
	// Only old members may be stopped. Re-read NIC and owner on every call.
	VerifyMember(ctx context.Context, key network.Key, member Member, requireRunning bool) c.Reason
}

type Target struct {
	Key                                                                        network.Key
	Mode, ServerVersion, ReservationID, FrontendID, ListenerID, Owner, Address string
	Port                                                                       int
}

type Member struct {
	Binding        c.Binding
	NICID, Address string
}

// Plan is a protected, immutable management intent. Zero Old means initial
// attachment. Zero New means explicit removal, never a failed replacement.
type Plan struct {
	ID       string
	Old, New Member
}

// Grant must be re-read from a trusted authority. A new plan or a change to
// credentials, reservation or authorization must fence the old GrantID.
type Grant struct {
	Target                                                                    Target
	GrantID                                                                   string
	Plan                                                                      Plan
	ValidUntil                                                                time.Time
	ManagementCIDR, NodeCIDR, PodCIDR, ServiceCIDR, Reserved, IPSAN           string
	Exclusive, ManagementRoute, NodeReturnRoute, HealthRoute, DelegateMembers bool
}

type Snapshot struct {
	Target                                  Target
	GrantID, Revision                       string
	PassThrough, Exclusive, DelegateMembers bool
	Members                                 []Member
}

type Change struct {
	Target                    Target
	GrantID, Revision, PlanID string
	Member                    Member
	Add                       bool
}

// Client is the trusted listener administrator's narrow API. Apply must
// atomically check the current grant, plan and revision, enforce expiry,
// and deduplicate by grant, plan and direction. Reads must be authoritative.
type Client interface {
	Read(context.Context, Target) (Snapshot, c.Reason)
	Apply(context.Context, Change) c.Reason
}

type Controls struct {
	Resolve func(context.Context, Target) (Grant, c.Reason)
	Client  Client
	// Healthy checks /readyz at the supplied IP using the original credentials
	// and frontend IP SAN, directly for a backend and via the listener for final verification.
	Healthy func(context.Context, Target, string) c.Reason
}

type Endpoint struct {
	platform  c.Platform
	inventory Inventory
	controls  Controls
}

func New(platform c.Platform, inventory Inventory, controls Controls) *Endpoint {
	return &Endpoint{platform: platform, inventory: inventory, controls: controls}
}
