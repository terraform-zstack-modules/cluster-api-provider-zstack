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

package catalog

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"slices"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
)

type Call func(context.Context, string, string, any, any) c.Reason

const enabled = "Enabled"

var uuid = regexp.MustCompile("^[0-9a-f]{32}$")

// No unscoped list or display-name fallback. Reject truncated results, even
// when one of the returned rows matches the requested identifier.
func query[T any](ctx context.Context, call Call, path, filter string) ([]T, c.Reason) {
	var result struct {
		Inventories []T
		Total       *int
	}
	params := url.Values{"q": {filter}, "replyWithCount": {"true"}, "limit": {"100"}}
	if reason := call(ctx, http.MethodGet, path+"?"+params.Encode(), nil, &result); reason != c.NoFailure {
		return nil, reason
	}
	n := len(result.Inventories)
	if n == 0 || n >= 100 || result.Total == nil || *result.Total != n {
		return nil, c.InvalidResponse
	}
	return result.Inventories, c.NoFailure
}

type image struct {
	UUID, State, Status, Architecture, Format, MediaType string
	Size                                                 int64
}
type offering struct {
	UUID, State        string
	CPUNum, MemorySize int64
}
type ipRange struct {
	UUID, L3NetworkUUID, NetworkCIDR, StartIP, EndIP, Gateway string
	IPVersion                                                 int
}
type l3 struct {
	UUID, State, Type, Category string
	IPVersion                   int
	System, EnableIPAM          *bool
	IPRanges                    []ipRange
	NetworkServices             []struct{ L3NetworkUUID, NetworkServiceProviderUUID, NetworkServiceType string }
}

func Verify(ctx context.Context, call Call, scope c.Scope, account, user string, q cloud.CatalogQuery) c.Reason {
	if scope != q.Scope || account != q.AccountUUID || !uuid.MatchString(account) || user != q.UserUUID ||
		!uuid.MatchString(q.ImageID) || !uuid.MatchString(q.NetworkID) || q.VirtualBytes <= 0 || q.Architecture == "" || q.ServerVersion == "" || len(q.Offerings) != 2 {
		return c.ScopeMismatch
	}
	switch scope.Platform {
	case c.Cloud:
		if !uuid.MatchString(user) || user == account {
			return c.PermissionDenied
		}
	case c.ZSvirt:
		if user != "" {
			return c.PermissionDenied
		}
		type project struct{ UUID, Type, State string }
		rows, reason := query[project](ctx, call, "accounts", "uuid="+account)
		if reason != c.NoFailure {
			return reason
		}
		if len(rows) != 1 || rows[0] != (project{account, "Normal", enabled}) {
			return c.ScopeMismatch
		}
	default:
		return c.ScopeMismatch
	}
	var version struct{ Version string }
	if reason := call(ctx, http.MethodPut, "management-nodes/actions", map[string]any{"getVersion": struct{}{}}, &version); reason != c.NoFailure {
		return reason
	}
	if version.Version != q.ServerVersion {
		return c.ScopeMismatch
	}
	images, reason := query[image](ctx, call, "images", "uuid="+q.ImageID)
	if reason != c.NoFailure {
		return reason
	}
	if len(images) != 1 || images[0] != (image{q.ImageID, enabled, "Ready", q.Architecture, "qcow2", "RootVolumeTemplate", q.VirtualBytes}) {
		return c.ScopeMismatch
	}
	if reason := verifyOfferings(ctx, call, q.Offerings); reason != c.NoFailure {
		return reason
	}
	return verifyNetwork(ctx, call, q)
}

func verifyOfferings(ctx context.Context, call Call, offerings []string) c.Reason {
	for i, id := range offerings {
		if !uuid.MatchString(id) {
			return c.InvalidRequest
		}
		if slices.Contains(offerings[:i], id) {
			continue
		}
		rows, reason := query[offering](ctx, call, "instance-offerings", "uuid="+id)
		if reason != c.NoFailure {
			return reason
		}
		if len(rows) != 1 || rows[0].UUID != id || rows[0].State != enabled || rows[0].CPUNum <= 0 || rows[0].MemorySize <= 0 {
			return c.ScopeMismatch
		}
	}
	return c.NoFailure
}

func verifyNetwork(ctx context.Context, call Call, q cloud.CatalogQuery) c.Reason {
	nets, reason := query[l3](ctx, call, "l3-networks", "uuid="+q.NetworkID)
	if reason != c.NoFailure {
		return reason
	}
	if len(nets) != 1 || nets[0].UUID != q.NetworkID {
		return c.ScopeMismatch
	}
	n := nets[0]
	if n.State != enabled || n.Type != "L3BasicNetwork" || n.Category != "Private" || n.IPVersion != 4 ||
		n.System == nil || *n.System || n.EnableIPAM == nil || !*n.EnableIPAM {
		return c.Unsupported
	}
	services := map[string]bool{}
	for _, svc := range n.NetworkServices {
		kind := svc.NetworkServiceType
		if kind != "DHCP" && kind != "Userdata" {
			continue
		}
		if services[kind] || svc.L3NetworkUUID != q.NetworkID || !uuid.MatchString(svc.NetworkServiceProviderUUID) {
			return c.Conflict
		}
		services[kind] = true
	}
	if !services["DHCP"] || !services["Userdata"] {
		return c.Unsupported
	}
	return verifyRanges(ctx, call, q, n.IPRanges)
}

func verifyRanges(ctx context.Context, call Call, q cloud.CatalogQuery, embedded []ipRange) c.Reason {
	rows, reason := query[ipRange](ctx, call, "l3-networks/ip-ranges", "l3NetworkUuid="+q.NetworkID)
	if reason != c.NoFailure {
		return reason
	}
	if len(rows) != len(q.Ranges) || len(rows) != len(embedded) {
		return c.Conflict
	}
	seen := map[string]bool{}
	observed := map[network.Range]bool{}
	for _, r := range rows {
		item := network.Range{NetworkID: r.L3NetworkUUID, CIDR: r.NetworkCIDR, Start: r.StartIP, End: r.EndIP, Gateway: r.Gateway}
		if observed[item] || !uuid.MatchString(r.UUID) || seen[r.UUID] || r.L3NetworkUUID != q.NetworkID || r.IPVersion != 4 ||
			!slices.Contains(embedded, r) || !slices.Contains(q.Ranges, item) {
			return c.Conflict
		}
		seen[r.UUID] = true
		observed[item] = true
	}
	return c.NoFailure
}
