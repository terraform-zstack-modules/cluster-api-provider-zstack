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

package zstack

import (
	"context"
	"crypto/sha256"
	"net/http"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/zstackio/zstack-sdk-go-v2/pkg/param"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

// The site-only adapter is not available on normal compute loans.
type siteSession struct{ *lifecycle }

func NewGatewayOpen(resolve Resolve, controls Retirement) identity.Open {
	open := NewLifecycleOpen(resolve, controls)
	return func(ctx context.Context, reg identity.Registration, h *http.Client, creds identity.Credentials) (identity.Session, error) {
		v, err := open(ctx, reg, h, creds)
		if err != nil {
			return v, err
		}
		return &siteSession{v.(*lifecycle)}, nil
	}
}

func (s *siteSession) GatewayTag(ctx context.Context, d vm.Delivery, tag string, remove bool, current func() bool) (vm.CopyState, error) {
	if d.Create.Check(s.scope, c.Create) != c.NoFailure || d.NetworkID != s.caps.NetworkID {
		return vm.CopyUnknown, identity.ErrAccessDenied
	}
	return s.cleanupBackend().GatewayTag(ctx, d, tag, remove, current)
}

func (s *siteSession) GatewayPowerRead(ctx context.Context, b c.Binding, start bool) ([]c.Instance, bool, c.Reason) {
	transition := "Stopping"
	if start {
		transition = "Starting"
	}
	return s.lookupVM(ctx, b, transition)
}

func (s *siteSession) GatewayPower(ctx context.Context, b c.Binding, start bool, operation string) c.Receipt {
	if !validBinding(b) || b.Scope != s.scope || !uuid.MatchString(operation) || s.caps.Scope != b.Scope || ctx.Err() != nil {
		return c.NewReceipt(c.Rejected, "", c.PermissionDenied)
	}

	path := vmPath + "/" + b.VMUUID + "/actions"
	if start {
		return s.submit(ctx, http.MethodPut, path, param.StartVmInstanceParam{}, b.VMUUID)
	}
	return s.submit(ctx, http.MethodPut, path, param.StopVmInstanceParam{}, b.VMUUID)
}

// RevokeGateway keeps the session identifier inside the trusted adapter.
func (s *session) RevokeGateway(ctx context.Context) error {
	id := s.id
	if s.Revoke(ctx) != nil || !uuid.MatchString(id) {
		return identity.ErrRevocationPending
	}
	return identity.ConfirmGatewayLogout(ctx, s.client, s.endpoint, id)
}

// GatewayJob reads the exact job from the current one-shot SDK operation.
// The caller never supplies a job URL. A pending job has no location body.
func (s *siteSession) GatewayJob(ctx context.Context, op c.Operation, id string) c.Receipt {
	b := op.Binding
	if !validBinding(b) || b.Scope != s.scope || s.caps.Scope != b.Scope || !uuid.MatchString(id) || !uuid.MatchString(s.id) {
		return c.Unconfirmed("", nil)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.endpoint+"/zstack/v1/api-jobs/"+id, nil)
	if err != nil {
		return c.Unconfirmed(id, err)
	}
	req.Header.Set("Authorization", "OAuth "+s.id)
	req.Header.Set("X-Session-Id", s.id)
	resp, err := s.client.Do(req)
	if err != nil {
		return c.Unconfirmed(id, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusAccepted {
		return c.NewReceipt(c.Accepted, id, c.NoFailure)
	}
	if reason := statusReason(resp.StatusCode); reason != c.NoFailure {
		return c.NewReceipt(c.Unknown, id, reason)
	}
	var result submission
	if resp.StatusCode != http.StatusOK || decodeResponse(resp, &result) != c.NoFailure || result.Location != "" || result.Inventory != nil && result.Inventory.UUID != b.VMUUID {
		return c.Unconfirmed(id, nil)
	}
	if op.Action == c.Retire {
		target, reason := s.InspectRetirement(ctx, b)
		if reason != c.NoFailure || target.State != c.InRecycleBin {
			return c.NewReceipt(c.Accepted, id, c.NoFailure)
		}
	} else if result.Inventory == nil {
		return c.Unconfirmed(id, nil)
	}
	return c.NewReceipt(c.Completed, id, c.NoFailure)
}

// GatewayDigest commits the exact SDK encoding without retaining user data.
func (s *siteSession) GatewayDigest(raw []byte) [32]byte {
	if len(raw) == 0 {
		return [32]byte{}
	}
	tag := userDataTag(c.NewBootstrap(raw))
	return sha256.Sum256([]byte(tag))
}

func (s *siteSession) GatewayIssued(ctx context.Context, d vm.Delivery, expected [32]byte) string {
	if d.Create.Check(s.scope, c.Create) != c.NoFailure || d.NetworkID != s.caps.NetworkID {
		return ""
	}
	return s.cleanupBackend().IssuedTag(ctx, d, expected)
}
