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

package contracts

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

const workerOffering = "worker-demo"

// adapterStub records which writes would have crossed the SDK boundary.
type adapterStub struct {
	caps   Capabilities
	writes []Operation
}

func (a *adapterStub) Capabilities(_ context.Context, scope Scope, network string) (Capabilities, Reason) {
	if scope != a.caps.Scope || network != a.caps.NetworkID {
		return Capabilities{}, ScopeMismatch
	}
	return a.caps, NoFailure
}

func (a *adapterStub) CreateVM(_ context.Context, req CreateRequest) Receipt {
	if reason := a.caps.CheckCreate(req); reason != NoFailure {
		return NewReceipt(Rejected, "", reason)
	}
	a.writes = append(a.writes, req.Operation)
	if a.caps.TaskQuery == Allowed {
		return NewReceipt(Accepted, "job-a", NoFailure)
	}
	return NewReceipt(Completed, "", NoFailure)
}

func (a *adapterStub) QueryTask(_ context.Context, op Operation, taskID string) Receipt {
	if a.caps.TaskQuery != Allowed {
		return NewReceipt(Unknown, "", Unsupported)
	}
	if len(a.writes) != 1 || op != a.writes[0] || taskID != "job-a" {
		return NewReceipt(Unknown, "", NotFound)
	}
	return NewReceipt(Completed, taskID, NoFailure)
}

func (a *adapterStub) LookupVM(_ context.Context, binding Binding) ([]Instance, Reason) {
	if binding.Scope != a.caps.Scope {
		return nil, ScopeMismatch
	}
	if len(a.writes) == 1 && binding == a.writes[0].Binding {
		return []Instance{{Binding: binding, Protected: true, State: Present}}, NoFailure
	}
	return nil, NotFound
}

func fixture(t *testing.T, platform Platform) (Capabilities, CreateRequest) {
	t.Helper()
	data, err := os.ReadFile("../../../test/fixtures/connection/policy.json")
	if err != nil {
		t.Fatal(err)
	}
	var sample struct {
		Profiles map[Platform]struct {
			Platform                                           Platform
			Namespace, ConnectionID, Project, Network, ImageID string
			Grant                                              []Permission
		}
	}
	if err := json.Unmarshal(data, &sample); err != nil {
		t.Fatal(err)
	}
	p := sample.Profiles[platform]
	scope := Scope{p.Platform, p.Namespace, p.ConnectionID, p.Project}
	caps := Capabilities{
		Scope: scope, NetworkID: p.Network, Network: Allowed, BootstrapDelivery: Allowed,
		Permissions: map[Permission]Decision{}, MaxBootstrapBytes: 1024,
	}
	for _, permission := range p.Grant {
		caps.Permissions[permission] = Allowed
	}
	if platform == ZSvirt {
		caps.TaskQuery = Allowed
	}
	return caps, CreateRequest{
		Operation: Operation{
			Binding: Binding{scope, "cluster-uid", "machine-uid", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
			Action:  Create, ID: "intent-a",
		},
		Name: "worker-a", ImageID: p.ImageID, NetworkID: p.Network, OfferingID: workerOffering,
		RootDiskGiB: 40, Bootstrap: NewBootstrap([]byte("synthetic")),
	}
}

func TestScopedAdapters(t *testing.T) {
	for _, platform := range []Platform{Cloud, ZSvirt} {
		t.Run(string(platform), func(t *testing.T) {
			ctx := t.Context()
			caps, req := fixture(t, platform)
			stub := &adapterStub{caps: caps}
			var adapter Compute = stub
			op := req.Operation
			if _, reason := adapter.Capabilities(ctx, op.Binding.Scope, req.NetworkID); reason != NoFailure {
				t.Fatal(reason)
			}
			r := adapter.CreateVM(ctx, req)
			if platform == ZSvirt {
				if r.Outcome() != Accepted || r.TaskID() != "job-a" {
					t.Fatal(r)
				}
				if adapter.QueryTask(ctx, op, r.TaskID()).Outcome() != Completed {
					t.Fatal("job did not complete")
				}
			} else if r.Outcome() != Completed || r.TaskID() != "" {
				t.Fatal(r)
			}
			if adapter.QueryTask(ctx, op, "missing").Outcome() != Unknown {
				t.Fatal("missing job resolved a write")
			}
			found, reason := adapter.LookupVM(ctx, op.Binding)
			if reason != NoFailure || len(found) != 1 || found[0].Binding != op.Binding || !found[0].Protected {
				t.Fatal("could not recover the preallocated VM")
			}
			if len(stub.writes) != 1 || stub.writes[0] != op {
				t.Fatal("unexpected mutation or duplicate write")
			}
		})
	}
}

func TestPreflightDenials(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Capabilities, *CreateRequest)
		want   Reason
	}{
		{"foreign project", func(_ *Capabilities, r *CreateRequest) { r.Operation.Binding.Scope.Project = "project-other" }, ScopeMismatch},
		{"other connection", func(_ *Capabilities, r *CreateRequest) { r.Operation.Binding.Scope.ConnectionID = "conn-other" }, ScopeMismatch},
		{"other network", func(_ *Capabilities, r *CreateRequest) { r.NetworkID = "network-other" }, ScopeMismatch},
		{"blank image ID", func(_ *Capabilities, r *CreateRequest) { r.ImageID = "  " }, InvalidRequest},
		{"blank network ID", func(_ *Capabilities, r *CreateRequest) { r.NetworkID = "  " }, InvalidRequest},
		{"missing VM UUID", func(_ *Capabilities, r *CreateRequest) { r.Operation.Binding.VMUUID = "" }, InvalidRequest},
		{"missing machine", func(_ *Capabilities, r *CreateRequest) { r.Operation.Binding.MachineUID = "" }, InvalidRequest},
		{"wrong action", func(_ *Capabilities, r *CreateRequest) { r.Operation.Action = Retire }, InvalidRequest},
		{"missing grant", func(c *Capabilities, _ *CreateRequest) { delete(c.Permissions, VMCreate) }, PermissionUnknown},
		{"denied grant", func(c *Capabilities, _ *CreateRequest) { c.Permissions[OperationRead] = Denied }, PermissionDenied},
		{"unknown network", func(c *Capabilities, _ *CreateRequest) { c.Network = Unverified }, Unsupported},
		{"unsupported delivery", func(c *Capabilities, _ *CreateRequest) { c.BootstrapDelivery = Denied }, Unsupported},
		{"empty bootstrap", func(_ *Capabilities, r *CreateRequest) { r.Bootstrap = Bootstrap{} }, InvalidRequest},
		{"oversize bootstrap", func(c *Capabilities, _ *CreateRequest) { c.MaxBootstrapBytes = 1 }, InvalidRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			caps, req := fixture(t, Cloud)
			tc.change(&caps, &req)
			stub := adapterStub{caps: caps}
			r := stub.CreateVM(t.Context(), req)
			if r.Outcome() != Rejected || r.Reason() != tc.want || len(stub.writes) != 0 {
				t.Fatal(r)
			}
		})
	}
}

func TestRedaction(t *testing.T) {
	const marker = "SECRET_MARKER"
	raw := []byte(marker)
	req := CreateRequest{Bootstrap: NewBootstrap(raw)}
	raw[0] = 'x'
	req.Bootstrap.Bytes()[0] = 'y'
	if string(req.Bootstrap.Bytes()) != marker {
		t.Fatal("shared bootstrap buffer")
	}
	err := fmt.Errorf("SDK response: %s: %w", marker, context.DeadlineExceeded)
	for _, value := range []any{req, req.Bootstrap, Unconfirmed("job-a", err), NewReceipt(Accepted, "https://host.invalid/?token="+marker, NoFailure)} {
		b, e := json.Marshal(value)
		if e != nil {
			t.Fatal(e)
		}
		if strings.Contains(string(b)+fmt.Sprintf("%v %+v %#v", value, value, value), marker) ||
			strings.Contains(string(b), "U0VDUkVUX01BUktFUg==") {
			t.Fatal("sensitive data leaked")
		}
	}
}

func TestMachineSizing(t *testing.T) {
	const memory = 4 << 30
	for _, tc := range []struct {
		name, offering string
		cpu            int
		memoryBytes    int64
		want           Reason
	}{
		{"offering", workerOffering, 0, 0, NoFailure},
		{"explicit", "", 2, memory, NoFailure},
		{"both", workerOffering, 2, memory, InvalidRequest},
		{"mixed", workerOffering, 0, memory, InvalidRequest},
		{"blank ID", " ", 0, 0, InvalidRequest},
		{"neither", "", 0, 0, InvalidRequest},
		{"missing CPU", "", 0, memory, InvalidRequest},
		{"missing memory", "", 2, 0, InvalidRequest},
		{"negative CPU", "", -1, memory, InvalidRequest},
		{"negative memory", "", 2, -1, InvalidRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			caps, req := fixture(t, Cloud)
			req.OfferingID, req.CPU, req.MemoryBytes = tc.offering, tc.cpu, tc.memoryBytes
			if got := caps.CheckCreate(req); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}
