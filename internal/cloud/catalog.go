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

package cloud

import (
	"context"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
)

// CatalogQuery contains only pinned inventory fields from a protected site
// profile. The adapter must compare them against live authenticated results.
type CatalogQuery struct {
	Scope                                c.Scope
	AccountUUID, UserUUID, ServerVersion string
	ImageID, Architecture, NetworkID     string
	VirtualBytes                         int64
	Offerings                            []string
	Ranges                               []network.Range
}

type CatalogReader interface {
	VerifyCatalog(context.Context, CatalogQuery) c.Reason
}
