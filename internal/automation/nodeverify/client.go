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

// Package nodeverify binds each observation to a registered workload node.
// It never constructs an attestation.Witness from node evidence.
package nodeverify

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net/netip"
	"strings"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	a "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/hostverify"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

type Mode string

const (
	Registered Mode = "RegisteredNode"
	Pinned     Mode = "PinnedNode"
	Enhanced   Mode = "HostWitness"
)

type Target struct {
	Subject        a.Subject
	Infrastructure client.ObjectKey
}

// Grant is read atomically from protected state by the site issuer. Revision
// changes on reattachment, revocation, boot change or credential rotation.
type Grant struct {
	RetiringWorker bool
	Target         Target
	Mode           Mode
	Operation      c.Operation
	Receipt        c.Receipt
	// OriginalTaskID comes from the immutable original submission, never the presented receipt.
	OriginalTaskID                                   string
	Revision                                         string
	SystemUID                                        types.UID
	ValidUntil                                       time.Time
	Access, ConnectionSecret                         string
	FullRead                                         bool
	Observer                                         ObserverPod
	Endpoint                                         netip.AddrPort
	ServerSPKI, ServerCertificate, ClientCertificate [sha256.Size]byte
}

// Session contains independent, restricted API loans. Close also revokes
// partially opened sessions. Workload must bypass informer caches.
// Pool must be dedicated to the loan: Collect closes it before Close.
type Session struct {
	Grant    Grant
	Workload client.Reader
	Pool     *identity.Pool
	Client   tls.Certificate
	Roots    *x509.CertPool
	Close    func(context.Context) error
}

type Site struct {
	Scope    c.Scope
	Mode     Mode
	Bindings identity.BindingStore
	Resolve  func(context.Context, Target) (Grant, error)
	Open     func(context.Context, Grant) (Session, error)
	Record   func(context.Context, hostverify.Audit) error
	Host     *hostverify.Client
	Channel  *Channel
}

// Observation retains the assurance level. It is never maintenance approval.
type Observation struct {
	Mode                   Mode
	AuditID, Revision      string
	Subject                a.Subject
	Outcome                string
	Platform, Guest        vm.CopyState
	ObservedAt, ValidUntil time.Time
}

type Client struct {
	site     Site
	active   sync.Map
	platform func(*identity.Pool) platformReader
}

func New(s Site) (*Client, error) {
	if s.Resolve == nil || s.Open == nil || s.Record == nil || s.Bindings.Reader == nil || s.Bindings.Authorize == nil ||
		(s.Mode != Registered && s.Mode != Pinned && s.Mode != Enhanced) || (s.Mode == Registered && s.Channel == nil) || (s.Mode == Enhanced && s.Host == nil) {
		return nil, a.ErrGrant
	}
	return &Client{site: s, platform: func(p *identity.Pool) platformReader { return livePlatform{p} }}, nil
}

func (cl *Client) Collect(ctx context.Context, t Target) (Observation, error) {
	op := t.Subject.Delivery.Create
	if cl == nil || op.Check(cl.site.Scope, c.Create) != c.NoFailure || t.Infrastructure.Namespace != cl.site.Scope.Namespace ||
		t.Infrastructure.Name == "" || t.Subject.NodeUID == "" || !wire.ValidBoot(t.Subject.BootID) || !validID(op.ID) {
		return Observation{}, a.ErrBinding
	}
	if _, busy := cl.active.LoadOrStore(op.Binding.VMUUID, true); busy {
		return Observation{}, a.ErrBusy
	}
	defer cl.active.Delete(op.Binding.VMUUID)
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var id [16]byte
	_, _ = rand.Read(id[:])
	audit := hostverify.Audit{ID: hex.EncodeToString(id[:]), OperationID: op.ID, Result: "Started"}
	var result Observation
	err := a.ErrGrant
	if ctx.Err() == nil && cl.site.Record(ctx, audit) == nil && ctx.Err() == nil {
		result, err = cl.collect(ctx, t)
		if err == nil {
			audit.Result = "Observed"
			if current(ctx, result) && cl.site.Record(ctx, audit) == nil && current(ctx, result) {
				result.AuditID = audit.ID
				return result, nil
			}
			err = a.ErrGrant
		}
	}
	finish, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	audit.Result = "Unknown"
	_ = cl.site.Record(finish, audit)
	return Observation{}, err
}

func current(ctx context.Context, r Observation) bool {
	now := time.Now()
	return ctx.Err() == nil && !now.Before(r.ObservedAt) && now.Before(r.ValidUntil)
}

func validID(s string) bool {
	_, err := hex.DecodeString(s)
	return len(s) == 32 && err == nil && strings.ToLower(s) == s && strings.Trim(s, "0") != ""
}

const gatewayAccess = "Gateway"

func (g Grant) valid(t Target, m Mode) bool {
	s := t.Subject
	d := s.Delivery
	scope := d.Create.Binding.Scope
	if g.RetiringWorker && (m != Registered || g.Access != gatewayAccess) || g.Target != t || g.Mode != m || g.SystemUID == "" || strings.TrimSpace(g.Revision) == "" || !time.Now().Before(g.ValidUntil) ||
		g.Operation != d.Create || !hostverify.Completed(g.Operation, g.Receipt) || g.OriginalTaskID != g.Receipt.TaskID() || !d.Version.Valid() || !g.FullRead || g.ConnectionSecret == "" ||
		(g.Access != gatewayAccess && (scope.Platform != c.Cloud || g.Access != "Native")) || s.MachineInfrastructureUID == "" ||
		!validID(s.Account) || !validID(s.TagUUID) || s.TagUUID == d.Create.ID || s.TagUUID == d.Create.Binding.VMUUID ||
		!validID(d.NetworkID) || !validID(d.ImageID) || !validID(d.Create.Binding.VMUUID) {
		return false
	}
	return g.validChannel(m)
}

func (g Grant) validChannel(m Mode) bool {
	var empty [sha256.Size]byte
	if m == Registered {
		return g.Observer.valid() && g.Endpoint == (netip.AddrPort{}) && g.ServerSPKI == empty && g.ServerCertificate == empty && g.ClientCertificate == empty
	}
	return m == Enhanced || (m == Pinned && g.Endpoint.IsValid() && g.Endpoint.Port() > 0 && g.ServerSPKI != empty && g.ServerCertificate != empty && g.ClientCertificate != empty)
}

func (cl *Client) collect(ctx context.Context, t Target) (out Observation, err error) {
	g, err := cl.site.Resolve(ctx, t)
	if err != nil || !g.valid(t, cl.site.Mode) || ctx.Err() != nil {
		return Observation{}, a.ErrGrant
	}
	ctx, cancel := context.WithDeadline(ctx, g.ValidUntil)
	defer cancel()
	s, openErr := cl.site.Open(ctx, g)
	defer func() {
		if !s.release(ctx) {
			out, err = Observation{}, a.ErrGrant
		}
	}()
	if s.Close == nil || openErr != nil || s.Grant != g || s.Workload == nil || ctx.Err() != nil {
		return Observation{}, a.ErrGrant
	}
	p := cl.platform(s.Pool)
	if err = cl.verify(ctx, s, p); err != nil {
		return Observation{}, err
	}
	if g.Mode == Enhanced {
		proof, e := cl.site.Host.CollectForReceipt(ctx, t.Subject, g.Receipt)
		if e != nil {
			return Observation{}, a.ErrHost
		}
		out = Observation{Outcome: proof.Outcome, Guest: proof.Guest, Platform: proof.Platform, ObservedAt: proof.ObservedAt, ValidUntil: proof.ValidUntil}
	} else {
		if g.Mode == Registered {
			out, err = cl.site.Channel.exchange(ctx, s)
		} else {
			out, err = exchange(ctx, s)
		}
		if err != nil {
			return Observation{}, err
		}
		out.Platform, err = p.inspect(ctx, g, out)
		if err != nil || (out.Platform != vm.CopyReadable && out.Platform != vm.CopyUnreadable) {
			return Observation{}, a.ErrPlatform
		}
	}
	if err = cl.verify(ctx, s, p); err != nil {
		return Observation{}, err
	}
	again, e := cl.site.Resolve(ctx, t)
	if e != nil || again != g || !current(ctx, out) {
		return Observation{}, a.ErrGrant
	}
	if g.ValidUntil.Before(out.ValidUntil) {
		out.ValidUntil = g.ValidUntil
	}
	out.Mode, out.Subject, out.Revision = g.Mode, t.Subject, g.Revision
	return out, nil
}

func (s Session) release(ctx context.Context) bool {
	ok := true
	if s.Pool != nil {
		finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		ok = s.Pool.Close(finish) == nil && finish.Err() == nil
		cancel()
	}
	finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	return s.Close != nil && s.Close(finish) == nil && finish.Err() == nil && ok
}
