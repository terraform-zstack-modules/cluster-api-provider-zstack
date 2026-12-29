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

// Package registration reconciles protected submission receipts and the
// automatic publisher's share of the v2 registration volume.
package registration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"time"

	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	strict "sigs.k8s.io/json"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
)

const (
	SecretName  = "capz-registration"
	documentKey = "registration.json"
	ledgerKey   = "receipts.json"
)

var (
	ErrLedger   = errors.New("RegistrationLedgerUnavailable")
	ErrCapacity = errors.New("RegistrationCapacityExceeded")
	ErrOwner    = errors.New("RegistrationOwnerMismatch")
	ErrGrant    = errors.New("RegistrationAuthorizationUnavailable")
)

// History is retained even when a publisher withdraws its grant. Binding and
// ApprovalID identify the last issued scope; neither authorizes an action.
type History struct {
	Target                             approval.Target
	Original                           delivery.Request
	Frontend                           lease.Frontend
	PolicyUID, Principal, PrincipalUID string
	Declaration                        string
	Objects                            map[string]types.UID
	ClusterUID, InfrastructureUID      types.UID
	ExternalID                         string
	Binding                            webhook.SiteBinding
	ApprovalID                         string
	Revision                           string
	Until                              time.Time
}

type volume struct {
	secret  core.Secret
	records map[types.UID]History
}

func (r Reconciler) load(ctx context.Context) (*volume, error) {
	v := &volume{}
	key := client.ObjectKey{Namespace: r.Resolver.SystemNamespace, Name: SecretName}
	if r.SecretUID == "" || r.Resolver.Reader == nil || key.Namespace == "" || r.Resolver.Reader.Get(ctx, key, &v.secret) != nil ||
		v.secret.UID != r.SecretUID || v.secret.DeletionTimestamp != nil || v.secret.ResourceVersion == "" ||
		v.secret.Type != core.SecretTypeOpaque || len(v.secret.Data[documentKey]) == 0 {
		return nil, ErrLedger
	}
	if extra, err := strict.UnmarshalStrict(v.secret.Data[ledgerKey], &v.records); err != nil || len(extra) != 0 || v.records == nil {
		return nil, ErrLedger
	}
	for uid, h := range v.records {
		if uid == "" || h.Target.UID != uid || h.Objects == nil || h.Target.Key.Namespace != h.Original.Namespace || h.Target.Key.Name != h.Original.Name || h.Principal == "" || h.PolicyUID == "" || len(h.Objects) > 7 {
			return nil, ErrLedger
		}
	}
	return v, nil
}

// ReadOriginal does not contact the tenant or reactivate an expired lease.
// The caller must independently authorize task readback against this identity.
func (r Reconciler) ReadOriginal(ctx context.Context, ref approval.Target) (History, error) {
	v, err := r.load(ctx)
	if err != nil {
		return History{}, err
	}
	h, ok := v.records[ref.UID]
	if !ok || h.Target != ref {
		return History{}, ErrOwner
	}
	return h, nil
}

func (v *volume) encode() error {
	raw, err := json.Marshal(v.records)
	if err != nil {
		return ErrLedger
	}
	v.secret.Data[ledgerKey] = raw
	total := 0
	for _, b := range v.secret.Data {
		total += len(b)
	}
	if total > core.MaxSecretSize {
		return ErrCapacity
	}
	return nil
}

// Registration and its ownership stamp change in the same resourceVersion.
// Never retry an ambiguous write. A later reconciliation starts with a GET.
func (r Reconciler) update(ctx context.Context, ref approval.Target, change func(*History, *volume) error, fence func() error) error {
	if r.Resolver.Writer == nil || ref.UID == "" {
		return ErrLedger
	}
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		v, err := r.load(ctx)
		if err != nil {
			return err
		}
		old := maps.Clone(v.secret.Data)
		h, ok := v.records[ref.UID]
		if ok && h.Target != ref {
			return ErrOwner
		}
		if err = change(&h, v); err != nil {
			return err
		}
		v.records[ref.UID] = h
		if err = v.encode(); err != nil {
			return err
		}
		if err = fence(); err != nil {
			return err
		}
		if maps.EqualFunc(old, v.secret.Data, bytes.Equal) {
			return nil
		}
		err = r.Resolver.Writer.Update(ctx, &v.secret)
		if err != nil && !apierrors.IsConflict(err) {
			return ErrLedger
		}
		return err
	})
	if apierrors.IsConflict(err) {
		return ErrLedger
	}
	return err
}

func (v *volume) replace(h *History, next *reg.Projection) error {
	data, revision, err := reg.MergeProjection(v.secret.Data[documentKey], string(h.ClusterUID), h.Revision, next)
	if err != nil {
		return err
	}
	v.secret.Data[documentKey] = data
	h.Revision = revision
	return nil
}

// OriginalTarget resolves only the protected name. The caller must next
// verify the live request UID, owner, withdrawal state and exact publication.
func (r Reconciler) OriginalTarget(ctx context.Context, uid types.UID) (approval.Target, error) {
	v, err := r.load(ctx)
	if err != nil {
		return approval.Target{}, err
	}
	h, ok := v.records[uid]
	if !ok || uid == "" || h.Target.UID != uid {
		return approval.Target{}, ErrOwner
	}
	return h.Target, nil
}
