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

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/internal/cleanup"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

type CleanupGrant = cleanup.Grant
type CleanupControls = cleanup.Controls
type CleanupGuest = cleanup.Guest

// NewCleanup opens a fresh project-scoped loan for each observation or action.
// The guest and grant callbacks must not borrow the session recursively.
func NewCleanup(pool *identity.Pool, controls CleanupControls) vm.CleanupChannel {
	return cleanup.Channel{Platform: c.ZSvirt, Pool: pool, Controls: controls,
		Borrow: func(compute c.Compute) cleanup.Backend {
			provider, ok := compute.(interface{ cleanupBackend() cleanup.Backend })
			if !ok {
				return cleanup.Backend{}
			}
			return provider.cleanupBackend()
		}}
}

func (s *session) cleanupBackend() cleanup.Backend {
	return cleanup.Backend{Account: s.account, Call: s.call,
		Delete: func(ctx context.Context, tag, create string) error {
			return cleanup.Submit(ctx, s.client, s.endpoint, s.id, tag, create)
		},
		Owner: func(ctx context.Context, b c.Binding) c.Reason {
			if s.id == "" || b.Scope != s.scope || b.Scope != s.caps.Scope || !validBinding(b) ||
				s.caps.Permissions[c.OperationRead] != c.Allowed {
				return c.PermissionDenied
			}
			return s.owner(ctx, b)
		}}
}
