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

package zsvirt

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	sdk "github.com/terraform-zstack-modules/zsphere-sdk-go/pkg/client"
	"github.com/terraform-zstack-modules/zsphere-sdk-go/pkg/param"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

// The site-only adapter is not available on normal compute loans.
type siteSession struct{ *lifecycle }

func NewGatewayOpen(resolve Resolve, controls Retirement) identity.Open {
	open := NewAccountLifecycleOpen(resolve, controls)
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

	ctx = sdk.WithJobUUID(ctx, operation)
	if start {
		loc, event, err := s.sdk.SubmitStartVmInstance(ctx, b.VMUUID, param.StartVmInstanceParam{})
		if err != nil {
			return uncertain(operation, err)
		}
		if event == nil {
			return c.Unconfirmed(operation, nil)
		}
		return classifyPower(b, operation, event.String(), loc != "")
	}
	loc, event, err := s.sdk.SubmitStopVmInstance(ctx, b.VMUUID, param.StopVmInstanceParam{})
	if err != nil {
		return uncertain(operation, err)
	}
	if event == nil {
		return c.Unconfirmed(operation, nil)
	}
	return classifyPower(b, operation, event.String(), loc != "")
}

func classifyPower(b c.Binding, operation, event string, pending bool) c.Receipt {
	var detail struct {
		Inventory *struct{ UUID string }
		Success   *bool
	}
	if json.Unmarshal([]byte(event), &detail) != nil || !pending && (detail.Inventory == nil || detail.Inventory.UUID != b.VMUUID) {
		return c.Unconfirmed(operation, nil)
	}
	return classify(c.Operation{Binding: b, ID: operation}, event, pending, operation)
}

// RevokeGateway keeps the session identifier inside the trusted adapter.
func (s *session) RevokeGateway(ctx context.Context) error {
	id := s.id
	if s.Revoke(ctx) != nil || !uuid.MatchString(id) {
		return identity.ErrRevocationPending
	}
	return identity.ConfirmGatewayLogout(ctx, s.client, s.endpoint, id)
}

// GatewayJob observes a power change without issuing another start or stop.
func (s *siteSession) GatewayJob(ctx context.Context, op c.Operation, id string) c.Receipt {
	b := op.Binding
	if !validBinding(b) || b.Scope != s.scope || s.caps.Scope != b.Scope || !uuid.MatchString(id) {
		return c.Unconfirmed("", nil)
	}
	result, err := s.sdk.QueryJob(ctx, id)
	if err != nil {
		return uncertain(id, err)
	}
	if result.State == sdk.JobProcessing {
		return c.NewReceipt(c.Accepted, id, c.NoFailure)
	}
	if result.State == sdk.JobSucceeded && result.Event != nil {
		return classifyPower(b, id, result.Event.String(), false)
	}
	return c.Unconfirmed(id, nil)
}

// GatewayDigest commits the exact SDK encoding without retaining user data.
func (s *siteSession) GatewayDigest(raw []byte) [32]byte {
	if len(raw) == 0 {
		return [32]byte{}
	}
	tag, err := sdk.VMUserDataTag(raw)
	if err != nil {
		return [32]byte{}
	}
	return sha256.Sum256([]byte(tag))
}

func (s *siteSession) GatewayIssued(ctx context.Context, d vm.Delivery, expected [32]byte) string {
	if d.Create.Check(s.scope, c.Create) != c.NoFailure || d.NetworkID != s.caps.NetworkID {
		return ""
	}
	return s.cleanupBackend().IssuedTag(ctx, d, expected)
}
