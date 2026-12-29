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

package policy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	strict "sigs.k8s.io/json"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
)

const EvidenceName = "capz-guest-evidence"

var ErrDenied = errors.New("GuestAuthorizationDenied")

// Approval is maintained by the independent site authority. The workload
// controller and issuer only have get on this UID-pinned ConfigMap.
type Approval struct {
	Binding                                                            lease.Binding
	Scope                                                              c.Scope
	ApprovalID                                                         string
	Opens, Closes, ValidUntil                                          time.Time
	AllowRead, AllowCancel, AllowRemove, AllowStopStart, LoadProtected bool
}
type Window struct {
	Approval
	StopID, StartID, RemoveID string
}

func identifier(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 16 && strings.Trim(s, "0") != "" && strings.ToLower(s) == s
}

// Subject comes from protected enrollment, never a tenant field.
type Subject struct {
	Owner   webhook.RequestOwner
	Binding webhook.SiteBinding
}
type SiteApproval struct {
	Subject Subject
	Window  Approval
}

// Explicit per-request entries are authoritative, including a malformed
// entry used to deny a particular request. Never fall back on parse errors.
func (s Subject) approval(cm *core.ConfigMap, b lease.Binding) (Approval, error) {
	var a Approval
	if raw, ok := cm.Data["approval."+string(b.RequestUID)]; ok {
		if bad, err := strict.UnmarshalStrict([]byte(raw), &a); err != nil || len(bad) > 0 {
			return Approval{}, ErrDenied
		}
		return a, nil
	}
	var site SiteApproval
	bad, err := strict.UnmarshalStrict([]byte(cm.Data["site.json"]), &site)
	a = site.Window
	if err != nil || len(bad) > 0 || site.Subject != s || s.Owner.Principal == "" || s.Owner.PrincipalUID == "" ||
		s.Binding.ConnectionID == "" || s.Binding.ConnectionID != a.Scope.ConnectionID || s.Owner.ConnectionID != s.Binding.ConnectionID ||
		s.Binding.PolicyUID == "" || s.Binding.PolicyUID != s.Owner.PolicyUID || s.Binding.PolicyGeneration < 1 || s.Binding.CredentialResourceVersion == "" ||
		a.Binding != (lease.Binding{}) || !identifier(a.ApprovalID) || a.Closes.After(a.ValidUntil) {
		return Approval{}, ErrDenied
	}
	// Bind the independent site approval to all three live identities. Do
	// not include mutable ConfigMap revisions or unrelated tenant entries.
	encoded, err := json.Marshal([]any{"capz/guest/approval/v1", cm.UID, site, b})
	if err != nil {
		return Approval{}, ErrDenied
	}
	sum := sha256.Sum256(encoded)
	a.ApprovalID = hex.EncodeToString(sum[:16])
	a.Binding = b
	return a, nil
}

func (s Subject) ReadWindow(ctx context.Context, api client.Reader, key client.ObjectKey, uid types.UID, b lease.Binding, op c.Operation) (Window, error) {
	var cm core.ConfigMap
	scope := op.Binding.Scope
	if api == nil || key.Name != EvidenceName || uid == "" || key.Namespace == "" || key.Namespace == scope.Namespace || b.RequestUID == "" || b.ClusterUID == "" || b.InfrastructureUID == "" ||
		string(b.ClusterUID) != op.Binding.ClusterUID || op.Check(scope, c.Create) != c.NoFailure || !identifier(op.ID) || !identifier(op.Binding.VMUUID) ||
		api.Get(ctx, key, &cm) != nil || cm.UID != uid || cm.ResourceVersion == "" || cm.DeletionTimestamp != nil || len(cm.BinaryData) > 0 || ctx.Err() != nil {
		return Window{}, ErrDenied
	}
	a, err := s.approval(&cm, b)
	if err != nil || a.Binding != b || a.Scope != scope || !identifier(a.ApprovalID) || a.ApprovalID == op.ID || a.ApprovalID == op.Binding.VMUUID ||
		!a.AllowRead || a.Opens.IsZero() || !a.Opens.Before(a.Closes) || !time.Now().Before(a.ValidUntil) {
		return Window{}, ErrDenied
	}
	derive := func(action string) string {
		sum := sha256.Sum256([]byte("capz/maintenance/v1/" + a.ApprovalID + "/" + op.ID + "/" + action))
		return hex.EncodeToString(sum[:16])
	}
	return Window{Approval: a, StopID: derive("stop"), StartID: derive("start"), RemoveID: derive("remove")}, nil
}
