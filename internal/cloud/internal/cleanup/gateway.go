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
	"crypto/sha256"
	"net/http"
	"strings"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

// GatewayTag reuses the two independent tag lookups. Missing rows, lost
// replies and short reads never authorize another removal.
func (b Backend) GatewayTag(ctx context.Context, d vm.Delivery, tag string, remove bool, current func() bool) (vm.CopyState, error) {
	if !validID(d.Create.Binding.VMUUID) || !validID(d.Create.ID) || !validID(tag) || !validID(d.ImageID) || !validID(d.NetworkID) ||
		current == nil {
		return vm.CopyUnknown, errDenied
	}
	state := b.read(ctx, Grant{Delivery: d, TagUUID: tag})
	if !remove {
		return state, nil
	}
	if state != vm.CopyReadable || !current() || ctx.Err() != nil {
		return vm.CopyUnknown, errDenied
	}
	return vm.CopyUnknown, b.Delete(ctx, tag, d.Create.ID)
}

// IssuedTag returns only the unique tag UUID after a fresh binding and
// two-filter read. The caller supplies a digest of the original SDK encoding.
func (b Backend) IssuedTag(ctx context.Context, d vm.Delivery, expected [32]byte) string {
	if expected == ([32]byte{}) || !validID(d.Create.Binding.VMUUID) {
		return ""
	}
	var page struct {
		Inventories []tag
		Total       *int
	}
	if b.Call(ctx, http.MethodGet, query("system-tags", "resourceUuid="+d.Create.Binding.VMUUID), nil, &page) != c.NoFailure ||
		page.Total == nil || *page.Total != len(page.Inventories) || len(page.Inventories) >= 100 {
		return ""
	}
	var id string
	for _, row := range page.Inventories {
		if !strings.HasPrefix(row.Tag, "userdata::") || sha256.Sum256([]byte(row.Tag)) != expected {
			continue
		}
		if id != "" || !validID(row.UUID) || row.ResourceUUID != d.Create.Binding.VMUUID {
			return ""
		}
		id = row.UUID
	}
	if id == "" || b.read(ctx, Grant{Delivery: d, TagUUID: id}) != vm.CopyReadable {
		return ""
	}
	return id
}
