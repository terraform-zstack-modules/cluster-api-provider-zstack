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
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// This snapshot only corroborates a synchronous local refusal after
// activation and successful recovery. It cannot authorize a retry itself.
// A concurrent cancellation on either create key also blocks this proof.
func (cl *Client) createUnclaimed(ctx context.Context, t Target) bool {
	return t.Action == CreateVM && cl.noWriteFence(ctx, t, "")
}

// The authority uses the same operation ID for the original read and
// the write. Block the refusal if either loan or the write fence survived.
func (cl *Client) removalUnclaimed(ctx context.Context, t Target) bool {
	if !tagCommand(t) || !t.valid(cl.site.Scope) {
		return false
	}
	t.Action, t.ReadOf = ReadOriginal, RemoveTag
	read := key(t)
	t.Action, t.ReadOf = RemoveTag, ""
	return cl.noWriteFence(ctx, t, read)
}

func (cl *Client) noWriteFence(ctx context.Context, t Target, read string) bool {
	s, ok := cl.journal.(Store)
	if !ok || ctx.Err() != nil || !t.valid(cl.site.Scope) ||
		s.API == nil || s.Namespace == "" || s.Namespace == cl.site.Scope.Namespace {
		return false
	}
	var rows corev1.ConfigMapList
	if s.API.List(ctx, &rows, client.InNamespace(s.Namespace)) != nil || rows.Continue != "" {
		return false
	}
	names, target := claimNames(cl.site, t), key(t)
	for i := range rows.Items {
		r := &rows.Items[i]
		if slices.Contains(names, r.Name) || r.Data[targetKey] == target ||
			read != "" && r.Data[targetKey] == read ||
			strings.HasPrefix(r.Name, prefix) && r.Data[targetKey] == "" {
			return false
		}
	}
	return ctx.Err() == nil
}
