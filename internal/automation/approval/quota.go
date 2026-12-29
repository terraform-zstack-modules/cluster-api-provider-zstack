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

package approval

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	strict "sigs.k8s.io/json"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
)

// A site administrator provisions the ledger before accepting traffic. Never
// recreate a missing ledger automatically: existing machines could still be live.
const LedgerName = "capz-node-quotas"

var (
	ErrQuota   = errors.New("ProjectQuotaExceeded")
	ErrLedger  = errors.New("QuotaLedgerUnavailable")
	ErrChanged = errors.New("RequestOrGrantChanged")
)

// Budget is the hard ceiling shared by all policies on an authenticated
// platform account. Connection or policy recreation cannot reset usage.
type Budget struct {
	Project    string    `json:"project"`
	Nodes      int32     `json:"nodes"`
	ValidUntil time.Time `json:"validUntil"`
}

type hold struct {
	Account      string `json:"account"`
	Namespace    string `json:"namespace"`
	Name         string `json:"name"`
	ConnectionID string `json:"connectionID"`
	PolicyUID    string `json:"policyUID"`
	Generation   int64  `json:"generation"`
	Nodes        int32  `json:"nodes"`
}

type ledger struct {
	Revision uint64             `json:"revision"`
	Budgets  map[string]Budget  `json:"budgets"`
	Holds    map[types.UID]hold `json:"holds"`
}

func (r *Resolver) transact(ctx context.Context, change func(*ledger) (bool, error)) error {
	if r.Reader == nil || r.Writer == nil || r.SystemNamespace == "" {
		return ErrLedger
	}
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var cm corev1.ConfigMap
		key := client.ObjectKey{Namespace: r.SystemNamespace, Name: LedgerName}
		if r.Reader.Get(ctx, key, &cm) != nil || cm.DeletionTimestamp != nil || cm.ResourceVersion == "" || cm.UID == "" {
			return ErrLedger
		}
		var l ledger
		unknown, err := strict.UnmarshalStrict([]byte(cm.Data["ledger.json"]), &l)
		if err != nil || len(unknown) != 0 || l.Budgets == nil || l.Holds == nil {
			return ErrLedger
		}
		for uid, h := range l.Holds {
			if uid == "" || h.Namespace == "" || h.Name == "" || h.ConnectionID == "" || h.PolicyUID == "" || h.Nodes < 2 || h.Generation < 1 || l.Budgets[h.Account].Project == "" {
				return ErrLedger
			}
		}
		dirty, err := change(&l)
		if err != nil || !dirty {
			return err
		}
		l.Revision++
		data, err := json.Marshal(l)
		if err != nil {
			return ErrLedger
		}
		cm.Data["ledger.json"] = string(data)
		// An unknown outcome is reconciled by reading this same UID on reentry.
		if err = r.Writer.Update(ctx, &cm); err != nil && !apierrors.IsConflict(err) {
			return ErrLedger
		}
		return err
	})
	if apierrors.IsConflict(err) {
		return ErrLedger
	}
	return err
}

func (r *Resolver) live(ctx context.Context, ref Target, deleting bool) (*infra.ZStackClusterRequest, error) {
	var obj infra.ZStackClusterRequest
	if r.Reader == nil || ref.UID == "" || r.Reader.Get(ctx, ref.Key, &obj) != nil || obj.UID != ref.UID ||
		obj.Generation < 1 || (obj.DeletionTimestamp != nil) != deleting || !slices.Contains(obj.Finalizers, infra.RequestFinalizer) {
		return nil, ErrChanged
	}
	return &obj, nil
}

func (r *Resolver) reserve(ctx context.Context, p *Plan) error {
	return r.transact(ctx, func(l *ledger) (bool, error) {
		if err := r.current(ctx, p); err != nil {
			return false, err
		}
		account := p.Request.Platform + "/" + p.Grant.Policy.AccountUUID
		budget, ok := l.Budgets[account]
		if !ok || budget.Project != p.Request.Project || budget.Nodes < 2 {
			return false, ErrLedger
		}
		if !time.Now().Before(budget.ValidUntil) {
			return false, ErrExpired
		}
		if budget.ValidUntil.Before(p.PublicationUntil) {
			p.PublicationUntil = budget.ValidUntil
		}
		if budget.ValidUntil.Before(p.Approvals.ValidUntil) {
			p.Approvals.ValidUntil = budget.ValidUntil
		}
		var used, policy int64
		for uid, h := range l.Holds {
			if uid == p.Target.UID {
				continue
			}
			if h.Account == account {
				used += int64(h.Nodes)
			}
			if h.PolicyUID == p.Grant.Binding.PolicyUID {
				policy += int64(h.Nodes)
			}
		}
		next := hold{Account: account, Namespace: p.Target.Key.Namespace, Name: p.Target.Key.Name,
			ConnectionID: p.Grant.Binding.ConnectionID, PolicyUID: p.Grant.Binding.PolicyUID,
			Generation: p.Generation, Nodes: 1 + p.Request.Workers.Replicas}
		old, exists := l.Holds[p.Target.UID]
		if exists {
			if old.Generation > next.Generation || old.Account != account || old.Namespace != next.Namespace || old.Name != next.Name ||
				old.ConnectionID != next.ConnectionID || old.PolicyUID != next.PolicyUID {
				return false, ErrChanged
			}
			// Reducing desired replicas alone is not proof of reclamation.
			next.Nodes = max(old.Nodes, next.Nodes)
		}
		if used+int64(next.Nodes) > int64(budget.Nodes) || policy+int64(next.Nodes) > int64(p.Grant.Policy.NodeQuota) {
			return false, ErrQuota
		}
		l.Holds[p.Target.UID] = next
		return old != next, nil
	})
}

// Release is called only after cancellation cleanup has accounted for all VMs.
// It works after policy revocation but not after dropping the request finalizer.
func (r *Resolver) Release(ctx context.Context, ref Target) error {
	return r.transact(ctx, func(l *ledger) (bool, error) {
		obj, err := r.live(ctx, ref, true)
		if err != nil {
			return false, err
		}
		h, ok := l.Holds[ref.UID]
		// Even empty cancellation must fence a concurrent first reservation.
		if !ok {
			return true, nil
		}
		owner, err := webhook.ReadRequestOwner(obj)
		if err != nil || owner.ConnectionID != h.ConnectionID || owner.PolicyUID != h.PolicyUID ||
			h.Namespace != obj.Namespace || h.Name != obj.Name {
			return false, ErrChanged
		}
		delete(l.Holds, ref.UID)
		return true, nil
	})
}

// ConfirmShrink requires the pool reconciler to have independently verified
// reclaim at this generation. Never call for a pending or ambiguous resize.
func (r *Resolver) ConfirmShrink(ctx context.Context, ref Target, generation int64, workers int32) error {
	return r.transact(ctx, func(l *ledger) (bool, error) {
		obj, err := r.live(ctx, ref, false)
		if err != nil {
			return false, err
		}
		h, ok := l.Holds[ref.UID]
		if !ok || obj.Generation != generation || h.Generation != generation || obj.Spec.WorkerReplicas != workers || workers < 1 || workers >= h.Nodes {
			return false, ErrChanged
		}
		if h.Nodes == workers+1 {
			return false, nil
		}
		h.Nodes = workers + 1
		l.Holds[ref.UID] = h
		return true, nil
	})
}
