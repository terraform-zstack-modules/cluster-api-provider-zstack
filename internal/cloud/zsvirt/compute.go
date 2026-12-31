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
	"encoding/json"
	"errors"
	"math"
	"net/netip"
	"regexp"
	"strings"

	sdk "github.com/terraform-zstack-modules/zsphere-sdk-go/pkg/client"
	"github.com/terraform-zstack-modules/zsphere-sdk-go/pkg/param"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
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

type vmRow struct {
	UUID, State string
	VmNics      []struct{ VmInstanceUuid, L3NetworkUuid, Ip string }
}
type refRow struct{ ResourceUuid, ResourceType, AccountUuid string }
type tagRow struct{ ResourceUuid, ResourceType, Tag string }

func (s *session) owner(ctx context.Context, b c.Binding) c.Reason {
	refs, reason := query[refRow](ctx, s, "accounts/resources/refs", "resourceUuid="+b.VMUUID)
	if reason != c.NoFailure {
		return reason
	}
	if len(refs) != 1 || refs[0].ResourceUuid != b.VMUUID || refs[0].ResourceType != vmType || refs[0].AccountUuid != s.account {
		return c.Conflict
	}
	tags, reason := query[tagRow](ctx, s, "user-tags", "resourceUuid="+b.VMUUID)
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
	vms, reason := query[vmRow](ctx, s, vmPath, "uuid="+b.VMUUID)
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

func validOperation(op c.Operation) bool {
	return validBinding(op.Binding) && uuid.MatchString(op.ID) && op.ID != op.Binding.VMUUID
}

func (s *session) CreateVM(ctx context.Context, r c.CreateRequest) c.Receipt {
	if reason := s.caps.CheckCreate(r); reason != c.NoFailure {
		return c.NewReceipt(c.Rejected, "", reason)
	}
	op := r.Operation
	if !validOperation(op) || !uuid.MatchString(r.ImageID) || r.OfferingID != "" && !uuid.MatchString(r.OfferingID) || r.RootDiskGiB > math.MaxInt64>>30 {
		return c.NewReceipt(c.Rejected, "", c.InvalidRequest)
	}
	if r.FixedIP != "" {
		return c.NewReceipt(c.Rejected, "", c.Unsupported)
	}
	raw := r.Bootstrap.Bytes()
	defer clear(raw)
	tag, err := sdk.VMUserDataTag(raw)
	if err != nil {
		return c.NewReceipt(c.Rejected, "", c.InvalidRequest)
	}
	size := r.RootDiskGiB << 30
	p := param.CreateVmInstanceParam{
		BaseParam: param.BaseParam{SystemTags: []string{tag}, UserTags: []string{marker(op.Binding)}},
		Params:    param.CreateVmInstanceParamDetail{ResourceUuid: &op.Binding.VMUUID, Name: r.Name, ImageUuid: &r.ImageID, L3NetworkUuids: []string{r.NetworkID}, RootDiskSize: &size},
	}
	if r.OfferingID != "" {
		p.Params.InstanceOfferingUuid = &r.OfferingID
	} else {
		p.Params.CpuNum = &r.CPU
		p.Params.MemorySize = &r.MemoryBytes
	}
	loc, event, err := s.sdk.SubmitCreateVmInstance(sdk.WithJobUUID(ctx, op.ID), p)
	if err != nil {
		return uncertain(op.ID, err)
	}
	if event == nil {
		return c.Unconfirmed(op.ID, nil)
	}
	// The SDK checks the job path and ID. Do not retain or follow a returned URL.
	return classify(op, event.String(), loc != "", "")
}

func uncertain(id string, err error) c.Receipt {
	var receipt *sdk.ReceiptError
	var native *sdk.ManagementError
	switch {
	case errors.As(err, &receipt):
		return c.Unconfirmed(id, nil)
	case errors.As(err, &native):
		reason := statusReason(native.Status)
		if reason == c.NoFailure || reason == c.NotFound {
			reason = c.InvalidResponse
		}
		return c.NewReceipt(c.Unknown, id, reason)
	default:
		return c.Unconfirmed(id, err)
	}
}

func classify(op c.Operation, event string, pending bool, knownID string) c.Receipt {
	var body struct {
		Success   *bool
		Inventory *struct{ UUID string }
	}
	if json.Unmarshal([]byte(event), &body) != nil || body.Success != nil && !*body.Success {
		return c.Unconfirmed(op.ID, nil)
	}
	if pending {
		if body.Inventory != nil {
			return c.Unconfirmed(op.ID, nil)
		}
		return c.NewReceipt(c.Accepted, op.ID, c.NoFailure)
	}
	if body.Inventory == nil && op.Action == c.Create || body.Inventory != nil && body.Inventory.UUID != op.Binding.VMUUID {
		return c.NewReceipt(c.Unknown, op.ID, c.Conflict)
	}
	return c.NewReceipt(c.Completed, knownID, c.NoFailure)
}

// QueryTask performs one authenticated read. NotFound instructs task.Observe
// to switch permanently to LookupVM for this persisted binding.
func (s *session) QueryTask(ctx context.Context, op c.Operation, taskID string) c.Receipt {
	if reason := op.Check(s.caps.Scope, op.Action); reason != c.NoFailure {
		return c.NewReceipt(c.Rejected, "", reason)
	}
	if !validOperation(op) || taskID != op.ID {
		return c.NewReceipt(c.Rejected, "", c.InvalidRequest)
	}
	result, err := s.sdk.QueryJob(ctx, taskID)
	if result.State == sdk.JobExpired {
		return c.NewReceipt(c.Unknown, taskID, c.NotFound)
	}
	if err != nil {
		return uncertain(taskID, err)
	}
	switch result.State {
	case sdk.JobProcessing:
		return c.NewReceipt(c.Accepted, taskID, c.NoFailure)
	case sdk.JobSucceeded:
		if result.Event != nil {
			return classify(op, result.Event.String(), false, taskID)
		}
	}
	return c.Unconfirmed(taskID, nil)
}
