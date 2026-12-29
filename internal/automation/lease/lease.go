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

// Package lease reserves administrator-owned ExternalTCP listeners. It never
// creates or modifies a frontend, a network, or a listener member.
package lease

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/types"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	d "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
)

const (
	ExternalTCP  = "ExternalTCP"
	KubeVIP      = "KubeVIP"
	port         = 6443
	LedgerName   = "capz-address-leases"
	IPAMName     = "capz-address-ipam"
	ProviderName = "capz-address-inventory"
)

var (
	ErrMode        = errors.New("EndpointModeBlocked")
	ErrLedger      = errors.New("AddressLedgerUnavailable")
	ErrEvidence    = errors.New("AddressEvidenceUnavailable")
	ErrOwner       = errors.New("AddressOwnerMismatch")
	ErrUnavailable = errors.New("NoApprovedAddress")
)

// VIPReport identifies the independent release decision for each platform.
// Administrator-supplied evidence cannot override the built-in verdict.
func VIPReport(platform c.Platform) (report, verdict string) {
	switch platform {
	case c.Cloud:
		return "docs/acceptance/vip-cloud.md", "Blocked"
	case c.ZSvirt:
		return "docs/acceptance/vip-zsvirt.md", "Blocked"
	default:
		return "", "Unknown"
	}
}

// Site is independent of the authorizing namespace and policy.
type Site struct {
	Platform      c.Platform `json:"platform"`
	ServerVersion string     `json:"serverVersion"`
	ConnectionID  string     `json:"connectionID"`
	AccountUUID   string     `json:"accountUUID"`
	Project       string     `json:"project"`
	NetworkID     string     `json:"networkID"`
}

type Frontend struct {
	Site
	Mode          string `json:"mode"`
	Host          string `json:"host"`
	Port          int32  `json:"port"`
	ReservationID string `json:"reservationID"`
	FrontendID    string `json:"frontendID"`
	ListenerID    string `json:"listenerID"`
	Owner         string `json:"owner"`
}

// Reservation is a protected IPAM and listener delegation, not a free-IP probe.
type Reservation struct {
	Frontend
	Revision        string    `json:"revision"`
	ValidUntil      time.Time `json:"validUntil"`
	Exclusive       bool      `json:"exclusive"`
	PassThrough     bool      `json:"passThrough"`
	DelegateMembers bool      `json:"delegateMembers"`
	RoutesVerified  bool      `json:"routesVerified"`
	IPSAN           string    `json:"ipSAN"`
}

type Binding struct {
	RequestUID        types.UID `json:"requestUID"`
	ClusterUID        types.UID `json:"clusterUID"`
	InfrastructureUID types.UID `json:"infrastructureUID"`
}

// Observation is an independent, protected provider and publisher readback.
// A release requires a new, exact binding fence even for an unbound request.
type Observation struct {
	Frontend
	Revision            string    `json:"revision"`
	ReservationRevision string    `json:"reservationRevision"`
	ObservedAt          time.Time `json:"observedAt"`
	ValidUntil          time.Time `json:"validUntil"`
	NoOtherUsers        bool      `json:"noOtherUsers"`
	PublishersAbsent    bool      `json:"publishersAbsent"`
	Publisher           Binding   `json:"publisher"`
	Fenced              Binding   `json:"fenced"`
}

type Lease struct {
	Frontend
	Binding
	Declaration         string    `json:"declaration"`
	ReservationRevision string    `json:"reservationRevision"`
	BoundAt             time.Time `json:"boundAt"`
	Namespace           string    `json:"namespace"`
	Name                string    `json:"name"`
	PolicyUID           string    `json:"policyUID"`
	Endpoint            string    `json:"endpoint"`
	ConnectionSecret    string    `json:"connectionSecret"`
}

// Approval is for a fresh Reserve/Current result only. ExternalID is pinned
// only after the infrastructure UID is known.
func (l Lease) Approval() d.EndpointApproval {
	e := d.EndpointApproval{Mode: l.Mode, Host: l.Host, ID: l.ReservationID, Reserved: l.Host + "/32", PassThrough: true, Exclusive: true,
		RouteVerified: true, SANVerified: true, Available: l.ClusterUID == "", ApprovedClusterUID: string(l.ClusterUID)}
	if l.InfrastructureUID != "" {
		e.ExternalID = registration.ExternalID(l.AccountUUID, l.Endpoint, l.ReservationID, l.FrontendID, l.ListenerID, l.Owner, e.Reserved, string(l.InfrastructureUID))
	}
	return e
}

func (l Lease) Target() cloud.Target {
	return cloud.Target{Key: network.Key{Scope: c.Scope{Platform: l.Platform, Namespace: l.Namespace, ConnectionID: l.ConnectionID, Project: l.Project},
		NetworkID: l.NetworkID, ClusterUID: string(l.ClusterUID)}, Mode: l.Mode, Address: l.Host, Port: port, ServerVersion: l.ServerVersion,
		ReservationID: l.ReservationID, FrontendID: l.FrontendID, ListenerID: l.ListenerID, Owner: l.Owner}
}

func nonempty(values ...string) bool {
	for _, v := range values {
		if v == "" || v != strings.TrimSpace(v) {
			return false
		}
	}
	return true
}

func (f Frontend) valid() bool {
	ip, err := netip.ParseAddr(f.Host)
	return err == nil && ip.Is4() && ip.IsGlobalUnicast() && f.Port == port && f.Mode == ExternalTCP &&
		(f.Platform == c.Cloud || f.Platform == c.ZSvirt) &&
		nonempty(f.ServerVersion, f.ConnectionID, f.AccountUUID, f.Project, f.NetworkID, f.ReservationID, f.FrontendID, f.ListenerID, f.Owner)
}

func site(p *approval.Plan) Site {
	g := p.Grant
	return Site{Platform: c.Platform(g.Identity.Platform), ServerVersion: g.Identity.ServerVersion, ConnectionID: g.Binding.ConnectionID,
		AccountUUID: g.Policy.AccountUUID, Project: g.Policy.Project, NetworkID: g.Policy.NetworkID}
}

func (r Reservation) eligible(p *approval.Plan) bool {
	if !r.valid() || r.Site != site(p) || !nonempty(r.Revision) || !r.Exclusive || !r.PassThrough || !r.DelegateMembers ||
		!r.RoutesVerified || r.IPSAN != r.Host || !time.Now().Before(r.ValidUntil) {
		return false
	}
	n, a := p.Request.Network, p.Approvals.Network
	g := cloud.Grant{Target: cloud.Target{Key: network.Key{NetworkID: r.NetworkID}, Address: r.Host}, Reserved: p.Grant.Policy.AddressPool,
		ManagementCIDR: a.ManagementCIDR, NodeCIDR: n.NodeCIDR, PodCIDR: n.PodCIDR, ServiceCIDR: n.ServiceCIDR}
	return g.ValidateRanges(a.Ranges) == c.NoFailure
}

func (o Observation) fresh(f Frontend) bool {
	now := time.Now()
	return o.Frontend == f && nonempty(o.Revision) && o.NoOtherUsers && !o.ObservedAt.IsZero() && !now.Before(o.ObservedAt) && now.Before(o.ValidUntil)
}

func (o Observation) permits(l Lease) bool {
	if !o.fresh(l.Frontend) || o.ReservationRevision != l.ReservationRevision || o.Fenced != (Binding{}) {
		return false
	}
	if o.PublishersAbsent {
		return o.Publisher == (Binding{})
	}
	return l.ClusterUID != "" && o.Publisher == l.Binding
}

func conflicts(a, b Frontend) bool {
	return a.Host == b.Host || a.ReservationID == b.ReservationID || a.FrontendID == b.FrontendID && a.ListenerID == b.ListenerID
}

func (m Manager) choose(ctx context.Context, p *approval.Plan, holds map[types.UID]Lease) (Lease, error) {
	reservations := map[string]Reservation{}
	stock := map[string]Observation{}
	if m.read(ctx, IPAMName, &reservations) == nil || m.read(ctx, ProviderName, &stock) == nil {
		return Lease{}, ErrEvidence
	}
	old, exists := holds[p.Target.UID]
	hosts := make([]string, 0, len(reservations))
	for host := range reservations {
		hosts = append(hosts, host)
	}
	slices.Sort(hosts)
	for _, host := range hosts {
		r := reservations[host]
		if host != r.Host || p.Request.Endpoint.Host != "" && p.Request.Endpoint.Host != host || !r.eligible(p) {
			continue
		}
		l := Lease{Frontend: r.Frontend, ReservationRevision: r.Revision, Binding: Binding{RequestUID: p.Target.UID}, Namespace: p.Target.Key.Namespace, Name: p.Target.Key.Name,
			PolicyUID: p.Grant.Binding.PolicyUID, Endpoint: p.Grant.Identity.Endpoint, ConnectionSecret: p.Grant.Identity.Credential.Name}
		if exists {
			l.Binding, l.BoundAt, l.Declaration = old.Binding, old.BoundAt, old.Declaration
			if l != old {
				continue
			}
		}
		if !stock[host].permits(l) || occupied(holds, l) {
			continue
		}
		return l, nil
	}
	return Lease{}, ErrUnavailable
}

func occupied(holds map[types.UID]Lease, l Lease) bool {
	for uid, other := range holds {
		if uid != l.RequestUID && (conflicts(l.Frontend, other.Frontend) || l.Namespace == other.Namespace && l.Name == other.Name) {
			return true
		}
	}
	return false
}
