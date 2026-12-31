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

package compute

import (
	"context"
	"fmt"
	"testing"
	"time"

	g "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

func TestPendingCloudRead(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reads int
	}{
		{"confirmed", 1}, {"absent", 1}, {"failed", 1}, {"revoked", 0}, {"expired", 0}, {"canceled", 0},
		{"other task", 0}, {"other member", 0}, {"other pool", 0}, {"other operation", 0}, {"retiring", 0},
		{"missing evidence", 0}, {"no read permit", 0}, {"zsvirt", 0}, {"completed", 0}, {"unknown", 0}, {"logout failed", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			const taskID = "abcd0000000000000000000000000000"
			scope := c.Scope{Platform: c.Cloud}
			if tc.name == "zsvirt" {
				scope.Platform = c.ZSvirt
			}
			s, req, permits := pendingSession(scope)
			op := req.Operation
			write, read := permits[0].Target, permits[1].Target
			s.permits = func(context.Context) ([]g.Permit, error) { return permits, nil }
			writes, reads, preflight := 0, 0, 0
			s.verify = func(_ context.Context, a g.Action) bool {
				return writes == 0 || a != g.ReadOriginal || tc.name != "revoked"
			}
			s.evidence = func(context.Context) ([]g.Evidence, error) {
				e := g.Evidence{Create: op, RequestUID: write.RequestUID, InfrastructureUID: write.InfrastructureUID, Site: permits[0].Site, MachineInfrastructureUID: "member", PoolUID: "pool", NetworkID: req.NetworkID, ImageID: req.ImageID, TaskID: taskID, Outcome: c.Accepted, TagDigest: [32]byte{1}}
				switch tc.name {
				case "other task":
					e.TaskID = "aaaa0000000000000000000000000000"
				case "other member":
					e.MachineInfrastructureUID = "other-member"
				case "other pool":
					e.PoolUID = "other-pool"
				case "other operation":
					e.Create.ID = "other-operation"
				case "retiring":
					e.Retirement = &vm.RetireClaim{}
				case "missing evidence":
					return nil, g.ErrDenied
				}
				return []g.Evidence{e}, nil
			}
			want := c.NewReceipt(c.Accepted, taskID, c.NoFailure)
			s.execute = func(_ context.Context, q g.Command) (g.Result, error) {
				if q.Target == write {
					writes++
					switch tc.name {
					case "logout failed":
						want = c.Unconfirmed("", g.ErrRevocation)
						return g.Result{Outcome: c.Accepted, TaskID: taskID}, g.ErrRevocation
					case "expired":
						permits[1].ValidUntil = time.Now()
					case "no read permit":
						permits = permits[:1]
					case "canceled":
						cancel()
					case "completed":
						want = c.NewReceipt(c.Completed, taskID, c.NoFailure)
					case "unknown":
						want = c.Unconfirmed(taskID, nil)
					}
					return g.Result{Outcome: want.Outcome(), TaskID: taskID, Reason: want.Reason()}, nil
				}
				if q.Target != read || len(q.Bootstrap) != 0 {
					t.Fatal("not an original read")
				}
				if writes == 0 {
					preflight++
					return g.Result{Outcome: c.Unknown, Reason: c.NotFound}, nil
				}
				reads++
				switch tc.name {
				case "absent":
					return g.Result{Outcome: c.Unknown, Reason: c.NotFound}, nil
				case "failed":
					return g.Result{}, g.ErrUncertain
				default:
					return g.Result{Outcome: c.Completed, Instance: &c.Instance{Binding: op.Binding, Protected: true, State: c.Present}}, nil
				}
			}
			if _, reason := s.Capabilities(ctx, scope, req.NetworkID); reason != c.NoFailure {
				t.Fatal("preflight failed")
			}
			got := s.CreateVM(ctx, req)
			if got != want || writes != 1 || reads != tc.reads || preflight != 1 {
				t.Fatalf("receipt=%v want=%v writes=%d reads=%d preflight=%d", got, want, writes, reads, preflight)
			}
		})
	}
}

func pendingSession(scope c.Scope) (session, c.CreateRequest, []g.Permit) {
	op := c.Operation{Action: c.Create, ID: "operation", Binding: c.Binding{Scope: scope, VMUUID: "vm"}}
	req := c.CreateRequest{Operation: op, ImageID: "image", NetworkID: "cloud-l3", Bootstrap: c.NewBootstrap([]byte("synthetic"))}
	write := g.Target{Action: g.CreateVM, Create: op, OperationID: op.ID, RequestUID: "request", InfrastructureUID: "infra"}
	read := write
	read.Action, read.ReadOf = g.ReadOriginal, g.CreateVM
	issue := func(q g.Command) g.Permit {
		auth := g.Authorization{Site: g.Site{Scope: scope}, Target: q.Target, Capabilities: c.Allowed, ValidUntil: time.Now().Add(time.Minute)}
		return g.Permit{Authorization: auth, NetworkID: req.NetworkID, ImageID: req.ImageID, MachineInfrastructureUID: "member", PoolUID: "pool", PayloadSHA256: q.Digest()}
	}
	permits := []g.Permit{issue(g.CreateCommand(write, req)), issue(g.Command{Target: read})}
	s := session{route: reg.Route{Scope: scope, RequestUID: write.RequestUID, InfrastructureUID: write.InfrastructureUID, NetworkID: req.NetworkID, ImageID: req.ImageID, MaxBootstrapBytes: 64}}
	s.record.Intent.Operation, s.record.State = op, vm.Claimed

	return s, req, permits
}

func TestCreateRefusal(t *testing.T) {
	wrapped := fmt.Errorf("ambiguous: %w", g.ErrCreateNotDispatched)
	for _, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
		for _, tc := range []struct {
			name   string
			result g.Result
			err    error
			want   c.Receipt
		}{
			{"not dispatched", g.Result{}, g.ErrCreateNotDispatched, c.NewReceipt(c.Rejected, "", c.PermissionDenied)},
			{"denied", g.Result{}, g.ErrDenied, c.Unconfirmed("", g.ErrDenied)},
			{"wrapped", g.Result{}, wrapped, c.Unconfirmed("", wrapped)},
			{"contradiction", g.Result{Outcome: c.Accepted, TaskID: "task"}, g.ErrCreateNotDispatched, c.Unconfirmed("", g.ErrCreateNotDispatched)},
		} {
			t.Run(string(platform)+"/"+tc.name, func(t *testing.T) {
				s, req, permits := pendingSession(c.Scope{Platform: platform})
				s.permits = func(context.Context) ([]g.Permit, error) { return permits, nil }
				s.verify = func(_ context.Context, a g.Action) bool { return a == g.CreateVM }
				calls := 0
				s.execute = func(_ context.Context, q g.Command) (g.Result, error) {
					calls++
					if q.Target != permits[0].Target {
						t.Fatal("unexpected command")
					}
					return tc.result, tc.err
				}
				if got := s.CreateVM(t.Context(), req); got != tc.want || calls != 1 {
					t.Fatalf("receipt=%v want=%v calls=%d", got, tc.want, calls)
				}
			})
		}
	}
}
