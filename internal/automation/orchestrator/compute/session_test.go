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
	"errors"
	"testing"
	"time"

	g "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

func TestDispatch(t *testing.T) {
	const tagID = "tag"
	for _, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
		scope := c.Scope{Namespace: "test", Project: "project", Platform: platform, ConnectionID: "site"}
		op := c.Operation{Action: c.Create, ID: "id", Binding: c.Binding{Scope: scope, ClusterUID: "owner", MachineUID: "machine", VMUUID: "vm"}}
		path := reg.Route{Scope: scope, RequestUID: "request", InfrastructureUID: "infra", NetworkID: "network", ImageID: "image", MaxBootstrapBytes: 64, Account: "principal"}
		var permits []g.Permit
		issued := func(q g.Command) {
			auth := g.Authorization{Target: q.Target, Capabilities: c.Allowed, ValidUntil: time.Now().Add(time.Minute), LogDigest: "digest", LogValidUntil: time.Now().Add(time.Minute)}
			permits = append(permits, g.Permit{Authorization: auth, ImageID: path.ImageID, NetworkID: path.NetworkID, PayloadSHA256: q.Digest()})
		}
		r := g.Target{Action: g.ReadOriginal, ReadOf: g.CreateVM, Create: op, OperationID: op.ID, RequestUID: path.RequestUID, InfrastructureUID: path.InfrastructureUID}
		issued(g.Command{Target: r})
		enabled := true
		var calls int
		s := session{route: path, verify: func(context.Context, g.Action) bool { return enabled }, permits: func(context.Context) ([]g.Permit, error) { return permits, nil }, execute: func(_ context.Context, q g.Command) (g.Result, error) {
			calls++
			switch {
			case q.Target.Action == g.CreateVM:
				return g.Result{}, g.ErrUncertain
			case q.Target.ReadOf == g.RetireVM:
				return g.Result{Outcome: c.Completed, Recycle: &c.RecycleTarget{Binding: op.Binding, RootVolumeUUID: "root", ImageID: path.ImageID, State: c.Present}}, nil
			case q.Target.ReadOf == g.RemoveTag:
				return g.Result{Outcome: c.Completed, PlatformCopy: vm.CopyUnreadable}, nil
			default:
				return g.Result{Outcome: c.Unknown, Reason: c.NotFound}, nil
			}
		}}
		s.record.State = vm.Prepared
		s.record.Intent.Operation = op
		ctx := t.Context()
		if _, v := s.LookupVM(ctx, op.Binding); v == c.NotFound {
			t.Fatal("opened without create permit")
		}
		write := r
		write.Action, write.ReadOf = g.CreateVM, ""
		req := c.CreateRequest{Operation: op, NetworkID: path.NetworkID, ImageID: path.ImageID, Bootstrap: c.NewBootstrap([]byte("synthetic"))}
		issued(g.CreateCommand(write, req))
		if _, v := s.LookupVM(ctx, op.Binding); v != c.NotFound {
			t.Fatal("prepared probe")
		}
		if s.CreateVM(ctx, req).Outcome() != c.Rejected {
			t.Fatal("write without CAS")
		}
		s.record.State = vm.Claimed
		if _, v := s.LookupVM(ctx, op.Binding); v == c.NotFound {
			t.Fatal("missing VM reopened")
		}
		if s.CreateVM(ctx, req).Outcome() != c.Unknown {
			t.Fatal("lost write")
		}
		count := calls
		req.Name = "changed"
		if s.CreateVM(ctx, req).Outcome() != c.Rejected || calls != count {
			t.Fatal("digest mismatch")
		}
		s.record.Delivery = vm.DeliveryVersion{SecretUID: "uid", ResourceVersion: "one", Channel: vm.UserData}
		d := vm.Delivery{Create: op, Version: s.record.Delivery, ImageID: path.ImageID, NetworkID: path.NetworkID}
		r.ReadOf, r.TagUUID = g.RemoveTag, tagID
		issued(g.Command{Target: r})
		if _, e := s.BootstrapTag(ctx, d, path.Account, "other", false); e == nil {
			t.Fatal("foreign tag")
		}
		if v, e := s.BootstrapTag(ctx, d, path.Account, tagID, false); e != nil || v != vm.CopyUnreadable {
			t.Fatal("tag projection")
		}
		writeTag := r
		writeTag.Action, writeTag.ReadOf = g.RemoveTag, ""
		issued(g.Command{Target: writeTag})
		dispatch := s.execute
		for _, test := range []struct {
			result    g.Result
			err, want error
		}{
			{g.Result{}, g.ErrRemovalNotDispatched, vm.ErrRemovalNotAttempted},
			{g.Result{Outcome: c.Completed}, g.ErrRemovalNotDispatched, g.ErrUncertain},
			{g.Result{}, errors.Join(g.ErrRemovalNotDispatched, g.ErrRevocation), g.ErrUncertain},
			{g.Result{}, g.ErrRevocation, g.ErrUncertain},
			{g.Result{}, g.ErrUncertain, g.ErrUncertain},
		} {
			s.execute = func(context.Context, g.Command) (g.Result, error) { return test.result, test.err }
			for _, remove := range []bool{false, true} {
				state, err := s.BootstrapTag(ctx, d, path.Account, tagID, remove)
				if state != vm.CopyUnknown || err != test.want {
					t.Fatalf("remove=%v: %v", remove, err)
				}
			}
		}
		s.execute = dispatch
		r.ReadOf, r.TagUUID, r.RootUUID = g.RetireVM, "", "root"
		issued(g.Command{Target: r})
		s.route.Cancel = true
		if _, reason := s.InspectRetirement(ctx, op.Binding); reason != c.NoFailure {
			t.Fatal("missing inventory")
		}
		r.Action, r.ReadOf = g.RetireVM, ""
		issued(g.Command{Target: r})
		if s.RetireVM(ctx, vm.RetireOperation(op)).Outcome() != c.Rejected {
			t.Fatal("missing retirement CAS")
		}
		enabled = false
		if _, reason := s.InspectRetirement(ctx, op.Binding); reason == c.NoFailure {
			t.Fatal("withdrawn")
		}
	}
}

func TestCredentialFreeRoute(t *testing.T) {
	scope := c.Scope{Namespace: "demo", Platform: c.Cloud, Project: "project", ConnectionID: "site"}
	req := identity.Request{Namespace: scope.Namespace, Platform: scope.Platform, Project: scope.Project, NetworkID: "network", Bound: &scope}
	req.ConnectionSecret.Namespace, req.ConnectionSecret.Name = scope.Namespace, "login"
	auth := func(context.Context, identity.Request) (identity.Registration, error) {
		return identity.Registration{Scope: scope, Tenant: "team", Credential: req.ConnectionSecret, Endpoint: "http://10.0.1.2:8080", AllowInsecureHTTP: true, VersionVerified: true}, nil
	}
	calls := 0
	pool, e := identity.NewRoutedPool(auth, func(context.Context, identity.Request, func(context.Context, c.Compute)) error {
		calls++
		return identity.ErrPermissionDenied
	}, nil, time.Second)
	if e != nil || pool.WithSession(t.Context(), req, nil) != identity.ErrPermissionDenied || calls != 1 {
		t.Fatal("unexpected lookup or fallback")
	}
	if pool.Close(t.Context()) != nil || pool.WithSession(t.Context(), req, nil) == nil || calls != 1 {
		t.Fatal("shutdown")
	}
}
