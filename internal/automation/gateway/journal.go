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
	"maps"
	"strings"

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
	label     = "infrastructure.cluster.x-k8s.io/gateway-site"
	prefix    = "capz-lease-"
	targetKey = "target"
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
		Immutable:  &immutable, Data: map[string]string{"site": key(ref.Site), targetKey: key(t)},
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
	if err != nil || row.Data[targetKey] != key(t) || row.DeletionTimestamp != nil {
		return ErrDenied
	}
	for _, name := range claimNames(ref.Site, t) {
		claim := tombstone(s.Namespace, name, map[string]string{targetKey: key(t), "ref": ref.ID})
		if s.API.Create(ctx, claim) != nil {
			return ErrDenied
		}
	}
	return nil
}

// Dispatch and cancellation must compete for exactly the same immutable keys.
// Neither a new lease nor a different operation on the same VM can bypass them.
func claimNames(site Site, t Target) []string {
	scope := key([]string{string(site.Scope.Platform), site.Scope.ConnectionID, site.Scope.Project, site.AccountUUID})
	names := []string{"capz-claimed-" + key([]string{scope, "operation", t.OperationID})}
	if t.Action == CreateVM {
		names = append(names, "capz-claimed-"+key([]string{scope, "create", t.Create.Binding.VMUUID}))
	}
	return names
}

// PowerUnclaimed checks pending and durable rows in one snapshot of the
// original protected journal. Only use in the same invocation, with a
// synchronous pre-Claim refusal and the original maintenance CAS fence.
// Absence alone cannot authorize replay after a timeout or restart.
func (cl *Client) PowerUnclaimed(ctx context.Context, t Target) bool {
	if cl == nil || ctx.Err() != nil || !cl.site.valid() ||
		(t.Action != StopVM && t.Action != StartVM) || !t.valid(cl.site.Scope) {
		return false
	}
	s, ok := cl.journal.(Store)
	if !ok || s.API == nil || s.Namespace == "" || s.Namespace == cl.site.Scope.Namespace {
		return false
	}
	var rows corev1.ConfigMapList
	if s.API.List(ctx, &rows, client.InNamespace(s.Namespace)) != nil || rows.Continue != "" {
		return false
	}
	want, target := claimNames(cl.site, t)[0], key(t)
	for i := range rows.Items {
		r := &rows.Items[i]
		if r.Name == want || r.Data[targetKey] == target ||
			strings.HasPrefix(r.Name, prefix) && r.Data[targetKey] == "" {
			return false
		}
	}
	return ctx.Err() == nil
}

func tombstone(namespace, name string, data map[string]string) *corev1.ConfigMap {
	immutable := true
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name}, Immutable: &immutable, Data: data}
}

// FenceCreate permanently prevents a late dispatch. A partial cancellation can
// resume, but an existing dispatcher claim (even before activation) blocks it.
func (s Store) FenceCreate(ctx context.Context, site Site, t Target) error {
	return s.checkFence(ctx, site, t, true)
}

// CreateFenced verifies both seals without changing the journal.
func (s Store) CreateFenced(ctx context.Context, site Site, t Target) bool {
	return s.checkFence(ctx, site, t, false) == nil
}

func (s Store) checkFence(ctx context.Context, site Site, t Target, write bool) error {
	if s.API == nil || s.Namespace == "" || s.Namespace == site.Scope.Namespace || !site.valid() || !t.valid(site.Scope) || t.Action != CreateVM {
		return ErrDenied
	}
	data := map[string]string{targetKey: key(t), "cancelled": key(site)}
	for _, name := range claimNames(site, t) {
		k := client.ObjectKey{Namespace: s.Namespace, Name: name}
		if write {
			if err := s.API.Create(ctx, tombstone(s.Namespace, name, maps.Clone(data))); err != nil && !kerrors.IsAlreadyExists(err) {
				return ErrDenied
			}
		}
		var row corev1.ConfigMap
		if s.API.Get(ctx, k, &row) != nil || client.ObjectKeyFromObject(&row) != k || row.UID == "" || row.ResourceVersion == "" || row.DeletionTimestamp != nil || row.Immutable == nil || !*row.Immutable || len(row.BinaryData) != 0 || !maps.Equal(row.Data, data) {
			return ErrDenied
		}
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
