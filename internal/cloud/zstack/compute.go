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

package zstack

import (
	"context"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/zstackio/zstack-sdk-go-v2/pkg/param"
	"github.com/zstackio/zstack-sdk-go-v2/pkg/view"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
)

const (
	vmPath      = "vm-instances"
	vmType      = "VmInstanceVO"
	ownerPrefix = "capz-owner::"
)

var uid = regexp.MustCompile("^[a-zA-Z0-9_-]+$")

func validBinding(b c.Binding) bool {
	return uuid.MatchString(b.VMUUID) && uid.MatchString(b.ClusterUID) && uid.MatchString(b.MachineUID)
}

func marker(b c.Binding) string { return ownerPrefix + b.ClusterUID + "::" + b.MachineUID }

type submission struct {
	Location  string
	Inventory *view.VmInstanceInventoryView
}

func (s *session) submit(ctx context.Context, method, path string, body any, vmID string) c.Receipt {
	var result submission
	if reason := s.call(ctx, method, path, body, &result); reason != c.NoFailure {
		return c.NewReceipt(c.Unknown, "", reason)
	}
	if result.Inventory != nil && result.Inventory.UUID == vmID && result.Location == "" {
		return c.NewReceipt(c.Completed, "", c.NoFailure)
	}
	if result.Inventory == nil && result.Location != "" {
		if id := s.jobID(result.Location); id != "" {
			return c.NewReceipt(c.Accepted, id, c.NoFailure)
		}
	}
	return c.NewReceipt(c.Unknown, "", c.InvalidResponse)
}

// Extract only the opaque job UUID. Never follow or retain a returned URL.
func (s *session) jobID(location string) string {
	u, err := url.Parse(location)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" {
		return ""
	}
	if (u.Scheme != "" || u.Host != "") && u.Scheme+"://"+u.Host != s.endpoint {
		return ""
	}
	id, ok := strings.CutPrefix(u.Path, "/zstack/v1/api-jobs/")
	if !ok || !uuid.MatchString(id) {
		return ""
	}
	return id
}

func (s *session) CreateVM(ctx context.Context, r c.CreateRequest) c.Receipt {
	return s.createVM(ctx, r, nil)
}

func (s *session) createVM(ctx context.Context, r c.CreateRequest, reservation *network.Reservation) c.Receipt {
	if reason := s.caps.CheckCreate(r); reason != c.NoFailure {
		return c.NewReceipt(c.Rejected, "", reason)
	}
	b := r.Operation.Binding
	if !validBinding(b) || !uuid.MatchString(r.ImageID) || r.RootDiskGiB > math.MaxInt64>>30 ||
		(r.OfferingID != "" && !uuid.MatchString(r.OfferingID)) {
		return c.NewReceipt(c.Rejected, "", c.InvalidRequest)
	}
	size := r.RootDiskGiB << 30
	p := param.CreateVmInstanceParam{
		BaseParam: param.BaseParam{
			SystemTags: []string{userDataTag(r.Bootstrap)},
			UserTags:   []string{marker(b)},
		},
		Params: param.CreateVmInstanceParamDetail{
			ResourceUuid: &b.VMUUID, Name: r.Name, ImageUuid: &r.ImageID,
			L3NetworkUuids: []string{r.NetworkID}, RootDiskSize: &size,
		},
	}
	if r.FixedIP != "" {
		if reservation == nil || reservation.FirstCreate != r.Operation || r.FixedIP != reservation.Endpoint.Host ||
			!time.Now().Before(reservation.ValidUntil) {
			return c.NewReceipt(c.Rejected, "", c.PermissionUnknown)
		}
		p.SystemTags = append(p.SystemTags, "staticIp::"+r.NetworkID+"::"+r.FixedIP)
	}
	if r.OfferingID != "" {
		p.Params.InstanceOfferingUuid = &r.OfferingID
	} else {
		p.Params.CpuNum, p.Params.MemorySize = &r.CPU, &r.MemoryBytes
	}
	// The SDK has no project field here. The authenticated, checked account
	// selects the project. Never override it with an untrusted request header.
	return s.submit(ctx, http.MethodPost, vmPath, p, b.VMUUID)
}

func (s *session) owner(ctx context.Context, b c.Binding) c.Reason {
	refs, reason := query[view.AccountResourceRefInventoryView](ctx, s, "accounts/resources/refs", "resourceUuid="+b.VMUUID)
	if reason != c.NoFailure {
		return reason
	}
	if len(refs) != 1 || refs[0].ResourceUuid != b.VMUUID || refs[0].ResourceType != vmType || refs[0].AccountUuid != s.account {
		return c.Conflict
	}
	tags, reason := query[view.UserTagInventoryView](ctx, s, "user-tags", "resourceUuid="+b.VMUUID)
	if reason != c.NoFailure {
		return reason
	}
	matches := 0
	for _, tag := range tags {
		if !strings.HasPrefix(tag.Tag, ownerPrefix) {
			continue
		}
		if tag.ResourceUuid != b.VMUUID || tag.ResourceType != vmType || tag.Tag != marker(b) {
			return c.Conflict
		}
		matches++
	}
	if matches != 1 {
		return c.Conflict
	}
	return c.NoFailure
}

func (s *session) LookupVM(ctx context.Context, b c.Binding) ([]c.Instance, c.Reason) {
	rows, _, reason := s.lookupVM(ctx, b, "")
	return rows, reason
}

// Only a site power read may opt into one exact transitional state.
// The UUID, project and protected owner must match before reporting it.
func (s *session) lookupVM(ctx context.Context, b c.Binding, transition string) ([]c.Instance, bool, c.Reason) {
	if b.Scope != s.scope || b.Scope != s.caps.Scope {
		return nil, false, c.ScopeMismatch
	}
	if !validBinding(b) {
		return nil, false, c.InvalidRequest
	}
	vms, reason := query[view.VmInstanceInventoryView](ctx, s, vmPath, "uuid="+b.VMUUID)
	if reason != c.NoFailure {
		return nil, false, reason
	}
	if len(vms) == 0 {
		return nil, false, c.NotFound
	}
	if len(vms) != 1 || vms[0].UUID != b.VMUUID {
		return nil, false, c.Conflict
	}
	if reason = s.owner(ctx, b); reason != c.NoFailure {
		return nil, false, reason
	}
	vm := vms[0]
	if transition != "" && vm.State == transition {
		return nil, true, c.NoFailure
	}
	instance := c.Instance{Binding: b, Protected: true}
	switch vm.State {
	case "Running":
		instance.Running = true
		instance.State = c.Present
	case "Stopped":
		instance.State = c.Present
	case "Destroyed":
		instance.State = c.InRecycleBin
	default:
		return nil, false, c.Unsupported
	}
	for _, nic := range vm.VmNics {
		if nic.VmInstanceUuid != b.VMUUID || nic.L3NetworkUuid != s.caps.NetworkID || nic.Ip == "" {
			continue
		}
		addr, err := netip.ParseAddr(nic.Ip)
		if err != nil || !addr.IsGlobalUnicast() || addr.Zone() != "" {
			return nil, false, c.InvalidResponse
		}
		instance.Addresses = append(instance.Addresses, addr.String())
	}
	return []c.Instance{instance}, false, c.NoFailure
}

// QueryTask cannot poll detached jobs on Cloud SDK v0.0.10. Recover only a
// confirmed creation from the original binding. Absence is never permission
// to resubmit and a live VM is not evidence that retirement succeeded.
func (s *session) QueryTask(ctx context.Context, op c.Operation, taskID string) c.Receipt {
	if reason := op.Check(s.scope, op.Action); reason != c.NoFailure {
		return c.NewReceipt(c.Unknown, "", reason)
	}
	if taskID != "" && !uuid.MatchString(taskID) {
		return c.NewReceipt(c.Unknown, "", c.InvalidRequest)
	}
	instances, reason := s.LookupVM(ctx, op.Binding)
	if reason != c.NoFailure {
		return c.NewReceipt(c.Unknown, taskID, reason)
	}
	if op.Action == c.Create && len(instances) == 1 && instances[0].State == c.Present && instances[0].Protected {
		return c.NewReceipt(c.Completed, taskID, c.NoFailure)
	}
	return c.NewReceipt(c.Unknown, taskID, c.Unsupported)
}
