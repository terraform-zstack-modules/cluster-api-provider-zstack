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

package cleanup

import (
	"context"
	"encoding/json"
	"time"

	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	strict "sigs.k8s.io/json"

	nv "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/nodeverify"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
)

const SecretName = "capz-cleanup"

// A pending collection fences the old files even if the projected volume
// hasn't caught up. A new owner of the same VM name cannot clear this marker.
type pending struct {
	Ref     reg.CleanupReference
	NodeUID types.UID
	Ticket  string
}
type snapshot struct {
	secret  core.Secret
	pair    reg.CleanupFiles
	pending pending
	vm      string
}

func decode(data []byte, out any) bool {
	violations, err := strict.UnmarshalStrict(data, out)
	return err == nil && len(violations) == 0
}

func (p Publisher) load(ctx context.Context, vm string) (*snapshot, error) {
	v := &snapshot{vm: vm}
	if p.API.Get(ctx, client.ObjectKey{Namespace: p.Namespace, Name: SecretName}, &v.secret) != nil ||
		v.secret.UID != p.SecretUID || v.secret.Type != core.SecretTypeOpaque || v.secret.ResourceVersion == "" || v.secret.DeletionTimestamp != nil {
		return nil, ErrUnknown
	}
	if v.secret.Data == nil {
		v.secret.Data = map[string][]byte{}
	}
	a, grant := v.secret.Data[vm+".grant.json"]
	o, guest := v.secret.Data[vm+".guest.json"]
	if grant != guest || grant && (!decode(a, &v.pair.Grant) || !decode(o, &v.pair.Guest) ||
		v.pair.Grant.Ref != v.pair.Guest.Ref || v.pair.Grant.NodeUID != v.pair.Guest.NodeUID ||
		v.pair.Grant.Assurance != v.pair.Guest.Assurance || !id.MatchString(v.pair.Grant.Assurance.CollectionID)) {
		return nil, ErrConflict
	}
	if raw, ok := v.secret.Data[vm+".pending"]; ok && (!decode(raw, &v.pending) || !id.MatchString(v.pending.Ticket)) {
		return nil, ErrConflict
	}
	return v, nil
}

func (v *snapshot) update(policy Policy, ticket string, files *reg.CleanupFiles) error {
	a := policy.authorization(ticket).Grant
	if old := v.pair.Grant; old.Assurance.CollectionID != "" && (old.Ref != a.Ref || old.NodeUID != a.NodeUID) {
		return ErrConflict
	}
	expected := pending{Ref: a.Ref, NodeUID: a.NodeUID, Ticket: ticket}
	marker := v.vm + ".pending"
	if files == nil {
		if v.pending.Ticket != "" && (v.pending.Ref != a.Ref || v.pending.NodeUID != a.NodeUID) {
			return ErrConflict
		}
		data, err := json.Marshal(expected)
		if err != nil {
			return ErrDenied
		}
		v.secret.Data[marker] = data
	} else {
		if v.pending != expected || v.pair.Guest.AuditID == files.Guest.AuditID ||
			!files.Guest.ObservedAt.After(v.pair.Guest.ObservedAt) || files.Grant != a {
			return ErrConflict
		}
		auth, err := json.Marshal(files.Grant)
		if err != nil {
			return ErrDenied
		}
		guest, err := json.Marshal(files.Guest)
		if err != nil {
			return ErrDenied
		}
		v.secret.Data[v.vm+".grant.json"] = auth
		v.secret.Data[v.vm+".guest.json"] = guest
		delete(v.secret.Data, marker)
	}
	size := 0
	for _, data := range v.secret.Data {
		size += len(data)
	}
	if size > core.MaxSecretSize {
		return ErrCapacity
	}
	return nil
}

func (p Publisher) change(ctx context.Context, expected Policy, ticket string, files *reg.CleanupFiles) error {
	t := expected.Grant.Target
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		v, e := p.load(ctx, t.Subject.Delivery.Create.Binding.VMUUID)
		if e != nil {
			return e
		}
		if e = v.update(expected, ticket, files); e != nil {
			return e
		}
		live, e := p.policy(ctx, t, false)
		if e != nil || live != expected || files != nil && !time.Now().Before(files.Guest.ValidUntil) {
			return ErrDenied
		}
		e = p.API.Update(ctx, &v.secret)
		if e != nil && !apierrors.IsConflict(e) {
			return ErrUnknown
		}
		return e
	})
	if apierrors.IsConflict(err) {
		return ErrConflict
	}
	return err
}

// Check returns the read-through guard for registration.WithCleanupCheck.
// Stale, missing or superseded projections require a new challenge. This
// guard neither creates a new observation nor extends an existing deadline.
func (p Publisher) Check(t nv.Target) reg.ConfirmCleanup {
	return func(ctx context.Context, f reg.CleanupFiles) bool {
		policy, err := p.policy(ctx, t, true)
		if err != nil || policy.authorization(f.Grant.Assurance.CollectionID).Grant != f.Grant ||
			policy.IsolationAccepted != f.Guest.IsolationAccepted || policy.Isolated != f.Guest.Isolated ||
			policy.DeliveryStopped != f.Guest.DeliveryStopped || policy.CredentialsInvalid != f.Guest.CredentialsInvalid ||
			policy.StopStartVerified != f.Guest.StopStartVerified ||
			!time.Now().Before(f.Guest.ValidUntil) {
			return false
		}
		v, err := p.load(ctx, t.Subject.Delivery.Create.Binding.VMUUID)
		return err == nil && v.pending.Ticket == "" && v.pair == f && ctx.Err() == nil && time.Now().Before(f.Guest.ValidUntil)
	}
}
