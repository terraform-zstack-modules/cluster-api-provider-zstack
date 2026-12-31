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

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/internal/catalog"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
)

// OpenCatalog reuses the login and TLS path without granting any compute
// capabilities. The caller gets only the catalog verification operation.
func OpenCatalog() identity.Open {
	return NewAccountOpen(func(context.Context, c.Scope, string, string) Profile { return Profile{} })
}

func (s *session) VerifyCatalog(ctx context.Context, q cloud.CatalogQuery) c.Reason {
	if s.id == "" {
		return c.CredentialExpired
	}
	return catalog.Verify(ctx, s.call, s.scope, s.account, s.user, q)
}
