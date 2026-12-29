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

package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Store requires a direct management API client and a dedicated, protected
// namespace. The writer can create but must never edit immutable claims.
type Store struct {
	API       client.Client
	Namespace string
}

const (
	label  = "infrastructure.cluster.x-k8s.io/gateway-site"
	prefix = "capz-lease-"
)

func key(v any) string {
	data, _ := json.Marshal(v)
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func (s Store) valid(ref Ref) bool {
	return s.API != nil && s.Namespace != "" && s.Namespace != ref.Site.Scope.Namespace &&
		ref.Site.valid() && valid(compact, ref.ID)
}

func (s Store) Begin(ctx context.Context, ref Ref, t Target) error {
	if !s.valid(ref) || !t.valid(ref.Site.Scope) {
		return ErrDenied
	}
	immutable := true
	pending := corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: s.Namespace, Name: prefix + ref.ID, Labels: map[string]string{label: key(ref.Site)[:48]}},
		Immutable:  &immutable, Data: map[string]string{"site": key(ref.Site), "target": key(t)},
	}
	if s.API.Create(ctx, &pending) != nil {
		return ErrDenied
	}
	return nil
}

func (s Store) pending(ctx context.Context, ref Ref) (*corev1.ConfigMap, error) {
	var row corev1.ConfigMap
	err := s.API.Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: prefix + ref.ID}, &row)
	if err != nil {
		return nil, err
	}
	if row.Immutable == nil || !*row.Immutable || row.Data["site"] != key(ref.Site) || row.Labels[label] != key(ref.Site)[:48] {
		return nil, ErrDenied
	}
	return &row, nil
}

func (s Store) Claim(ctx context.Context, ref Ref, t Target) error {
	if !s.valid(ref) || !t.valid(ref.Site.Scope) || t.Action == ReadOriginal || t.Action == ResolveCatalog {
		return ErrDenied
	}
	row, err := s.pending(ctx, ref)
	if err != nil || row.Data["target"] != key(t) || row.DeletionTimestamp != nil {
		return ErrDenied
	}
	// The key intentionally excludes lease, secret revision, policy and user.
	// Renegotiation or a restart must not license another copy of a write.
	scope := key([]string{string(ref.Site.Scope.Platform), ref.Site.Scope.ConnectionID, ref.Site.Scope.Project, ref.Site.AccountUUID})
	if s.tombstone(ctx, ref, t, key([]string{scope, "operation", t.OperationID})) != nil {
		return ErrDenied
	}
	// Neither reusing an operation ID on another VM nor changing the create
	// ID on the same VM is safe after an uncertain gateway response.
	if t.Action == CreateVM {
		return s.tombstone(ctx, ref, t, key([]string{scope, "create", t.Create.Binding.VMUUID}))
	}
	return nil
}

func (s Store) tombstone(ctx context.Context, ref Ref, t Target, id string) error {
	immutable := true
	claim := corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: s.Namespace, Name: "capz-claimed-" + id},
		Immutable: &immutable, Data: map[string]string{"target": key(t), "ref": ref.ID}}
	if s.API.Create(ctx, &claim) != nil {
		return ErrDenied
	}
	return nil
}

func (s Store) Finish(ctx context.Context, ref Ref) error {
	if !s.valid(ref) {
		return ErrDenied
	}
	row, err := s.pending(ctx, ref)
	if kerrors.IsNotFound(err) {
		return nil
	}
	if err != nil || row.ResourceVersion == "" {
		return ErrRevocation
	}
	// A version fence prevents replacement between the protected read and delete.
	if s.API.Delete(ctx, row, client.Preconditions{ResourceVersion: &row.ResourceVersion}) != nil {
		return ErrRevocation
	}
	return nil
}

// Pending returns only correlation IDs, not credentials or tenant inputs.
// Call after election with exclusive ownership, before issuing new leases.
func (s Store) Pending(ctx context.Context, site Site) ([]Ref, error) {
	if s.API == nil || s.Namespace == "" || s.Namespace == site.Scope.Namespace || !site.valid() {
		return nil, ErrDenied
	}
	var rows corev1.ConfigMapList
	if s.API.List(ctx, &rows, client.InNamespace(s.Namespace), client.MatchingLabels{label: key(site)[:48]}) != nil {
		return nil, ErrRevocation
	}
	out := make([]Ref, 0, len(rows.Items))
	for i := range rows.Items {
		row := &rows.Items[i]
		if len(row.Name) <= len(prefix) || row.Name[:len(prefix)] != prefix || row.Data["site"] != key(site) {
			return nil, ErrRevocation
		}
		ref := Ref{Site: site, ID: row.Name[len(prefix):]}
		if !s.valid(ref) {
			return nil, ErrRevocation
		}
		out = append(out, ref)
	}
	return out, nil
}
