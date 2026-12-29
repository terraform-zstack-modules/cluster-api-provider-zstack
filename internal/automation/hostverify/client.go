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

// Package hostverify consumes a site-approved, project-specific observation
// service. A platform without such an interface cannot be enrolled here.
package hostverify

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net/url"
	"regexp"
	"strings"
	"time"

	a "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

// Attachment must come from the protected completion record and current
// platform placement. HostID and SessionID must not be supplied by a guest.
type Attachment struct {
	Grant          a.Grant
	HostID         string
	OriginalTaskID string
}

// Lease is scoped by the independent site issuer to this attachment and read
// operation only. Close must revoke the lease even on a failed handshake.
type Lease struct {
	Attachment Attachment
	Client     tls.Certificate
	Close      func(context.Context) error
}

// Audit is safe to correlate with the protected create record. It deliberately
// omits the challenge, response, VM address and raw service errors.
type Audit struct{ ID, OperationID, Result string }

type Site struct {
	Scope                c.Scope
	Endpoint, Authorizer string
	Roots                *x509.CertPool
	ServerSPKI           [sha256.Size]byte
	Resolve              func(context.Context, a.Subject) (Attachment, error)
	Inspect              func(context.Context, a.Subject) (a.Readback, error)
	Open                 func(context.Context, Attachment) (Lease, error)
	Record               func(context.Context, Audit) error
}

type Client struct {
	site     Site
	verifier a.Verifier
}

// New accepts only a preconfigured HTTPS endpoint, dedicated CA pool and
// pinned service key. There is no discovery, fallback or default URL.
func New(site Site) (*Client, error) {
	u, err := url.Parse(site.Endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || u.Path == "" || site.Roots == nil || site.ServerSPKI == ([sha256.Size]byte{}) || site.Authorizer == "" ||
		site.Resolve == nil || site.Open == nil || site.Record == nil || site.Inspect == nil {
		return nil, a.ErrHost
	}
	site.Roots = site.Roots.Clone()
	client := &Client{site: site}
	client.verifier = a.Verifier{Authorizer: site.Authorizer, Observer: "sha256:" + hex.EncodeToString(site.ServerSPKI[:]),
		Authorize: client.authorize, Observe: client.observe, Inspect: site.Inspect}
	return client, nil
}

// attempt belongs to one synchronous Collect invocation only.
type attempt struct {
	id         string
	attachment Attachment
	receipt    *c.Receipt
}
type attemptKey struct{}

var operationID = regexp.MustCompile("^[0-9a-f]{32}$")

// Collect returns the validated copy states for the publisher. A successful
// read does not imply removal, isolation or maintenance approval.
func (cl *Client) Collect(ctx context.Context, s a.Subject) (a.Evidence, error) {
	return cl.collect(ctx, s, nil)
}

// CollectForReceipt requires both independently resolved records to identify
// the exact same create task.
func (cl *Client) CollectForReceipt(ctx context.Context, s a.Subject, r c.Receipt) (a.Evidence, error) {
	return cl.collect(ctx, s, &r)
}

// Completed checks native task formats. A synchronous completion has no job.
func Completed(op c.Operation, r c.Receipt) bool {
	if r.Outcome() != c.Completed {
		return false
	}
	id := r.TaskID()
	switch op.Binding.Scope.Platform {
	case c.Cloud:
		return id == "" || operationID.MatchString(id)
	case c.ZSvirt:
		return id == "" || id == op.ID
	default:
		return false
	}
}

func (cl *Client) collect(ctx context.Context, s a.Subject, receipt *c.Receipt) (a.Evidence, error) {
	op := s.Delivery.Create
	if cl == nil || op.Check(cl.site.Scope, c.Create) != c.NoFailure || !operationID.MatchString(op.ID) || strings.Trim(op.ID, "0") == "" {
		return a.Evidence{}, a.ErrHost
	}
	var id [16]byte
	_, _ = rand.Read(id[:])
	audit := Audit{ID: hex.EncodeToString(id[:]), OperationID: s.Delivery.Create.ID, Result: "Started"}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if ctx.Err() != nil || cl.site.Record(ctx, audit) != nil || ctx.Err() != nil {
		cl.unknown(ctx, audit)
		return a.Evidence{}, a.ErrHost
	}
	ctx = context.WithValue(ctx, attemptKey{}, &attempt{id: audit.ID, receipt: receipt})
	result, err := cl.verifier.Collect(ctx, s)
	if err != nil {
		cl.unknown(ctx, audit)
		return a.Evidence{}, err
	}
	audit.Result = "Observed"
	if ctx.Err() != nil || !time.Now().Before(result.ValidUntil) || cl.site.Record(ctx, audit) != nil ||
		ctx.Err() != nil || !time.Now().Before(result.ValidUntil) {
		cl.unknown(ctx, audit)
		return a.Evidence{}, a.ErrHost
	}
	return result, nil
}

// Cleanup and terminal failure audit have separate bounded budgets even if
// the caller cancelled. Neither can promote an unknown outcome to success.
func (cl *Client) unknown(ctx context.Context, audit Audit) {
	finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	audit.Result = "Unknown"
	_ = cl.site.Record(finish, audit)
}

func (cl *Client) authorize(ctx context.Context, s a.Subject) (a.Grant, error) {
	entry, err := cl.site.Resolve(ctx, s)
	if err != nil || entry.Grant.Scope != cl.site.Scope || strings.TrimSpace(entry.HostID) == "" || entry.HostID != strings.TrimSpace(entry.HostID) {
		return a.Grant{}, a.ErrGrant
	}
	state := ctx.Value(attemptKey{}).(*attempt)
	if !Completed(entry.Grant.Operation, entry.Grant.Receipt) || entry.OriginalTaskID != entry.Grant.Receipt.TaskID() || state.receipt != nil && entry.Grant.Receipt != *state.receipt {
		return a.Grant{}, a.ErrGrant
	}
	if state.attachment.HostID != "" && state.attachment != entry {
		return a.Grant{}, a.ErrGrant
	}
	state.attachment = entry
	return entry.Grant, nil
}

func (cl *Client) observe(ctx context.Context, _ a.Subject, ch wire.Challenge) (w a.Witness, err error) {
	state := ctx.Value(attemptKey{}).(*attempt)
	lease, openErr := cl.site.Open(ctx, state.attachment)
	if lease.Close == nil {
		return a.Witness{}, a.ErrHost
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		if lease.Close(closeCtx) != nil || closeCtx.Err() != nil {
			w, err = a.Witness{}, a.ErrHost
		}
	}()
	if openErr != nil || lease.Attachment != state.attachment || ctx.Err() != nil {
		return a.Witness{}, a.ErrHost
	}
	return cl.exchange(ctx, state.id, ch, lease)
}
