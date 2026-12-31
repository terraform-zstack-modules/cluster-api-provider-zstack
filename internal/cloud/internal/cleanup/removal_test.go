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

// Package cleanup implements the common checks for the two userdata tag APIs.
package cleanup

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

type removalSession struct {
	c.Compute
	state, reply                 vm.CopyState
	readErr, removeErr, closeErr error
	deletes                      int
}

func (s *removalSession) BootstrapTag(_ context.Context, _ vm.Delivery, _, _ string, remove bool) (vm.CopyState, error) {
	if !remove {
		return s.state, s.readErr
	}
	s.deletes++
	return s.reply, s.removeErr
}

type removalGuest struct{ Guest }

func (removalGuest) Read(_ context.Context, d vm.Delivery) (vm.CleanupEvidence, error) {
	return vm.CleanupEvidence{Delivery: d, Protected: true, NodeUID: "node", Outcome: vm.BootstrapConsumed, Guest: vm.CopyReadable, Isolated: true, DeliveryStopped: true}, nil
}

func removalChannel(t *testing.T, s *removalSession, cancel bool) (Channel, vm.Delivery) {
	t.Helper()
	scope := c.Scope{Platform: c.Cloud, Namespace: "tenant", ConnectionID: "conn", Project: "proj"}
	b := c.Binding{Scope: scope, ClusterUID: "c", MachineUID: "m", VMUUID: strings.Repeat("1", 32)}
	d := vm.Delivery{Create: c.Operation{Binding: b, Action: c.Create, ID: strings.Repeat("2", 32)}, Version: vm.DeliveryVersion{SecretUID: "u", ResourceVersion: "v", Channel: vm.UserData}, NetworkID: strings.Repeat("3", 32), ImageID: strings.Repeat("4", 32)}
	grant := Grant{Delivery: d, Account: strings.Repeat("5", 32), TagUUID: strings.Repeat("6", 32), ConnectionSecret: "secret", Access: "Gateway", ValidUntil: time.Now().Add(time.Minute), NodeUID: "node", FullRead: true, AllowRemove: true, Cancel: cancel}
	auth := func(_ context.Context, r identity.Request) (identity.Registration, error) {
		return identity.Registration{Tenant: "tenant", Scope: scope, VersionVerified: true, Endpoint: "http://192.168.1.1:8080", AllowInsecureHTTP: true, Credential: r.ConnectionSecret}, nil
	}
	route := func(ctx context.Context, _ identity.Request, dispatch func(context.Context, c.Compute)) error {
		dispatch(ctx, s)
		return s.closeErr
	}
	pool, err := identity.NewRoutedPool(auth, route, nil, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	controls := Controls{Guest: removalGuest{}, Resolve: func(context.Context, vm.Delivery) (Grant, error) { return grant, nil }}
	return Channel{Platform: c.Cloud, Pool: pool, Controls: controls, Borrow: func(c.Compute) Backend { return Backend{} }}, d
}

func TestProjectedRemovalAttempt(t *testing.T) {
	absent := vm.ErrRemovalNotAttempted
	for _, tc := range []struct {
		name    string
		session removalSession
		cancel  bool
		deletes int
		want    error
	}{
		{"no state", removalSession{}, false, 0, errUnavailable},
		{"read cancelled", removalSession{readErr: absent}, true, 0, errUnavailable},
		{"read conflict", removalSession{state: vm.CopyReadable, readErr: absent}, false, 0, errUnavailable},
		{"read not dispatched", removalSession{readErr: absent}, false, 0, absent},
		{"read uncertain", removalSession{readErr: errUncertain}, false, 0, errUnavailable},
		{"not dispatched", removalSession{state: vm.CopyReadable, removeErr: absent}, false, 1, absent},
		{"wrapped", removalSession{state: vm.CopyReadable, removeErr: errors.Join(absent, errDenied)}, false, 1, errUncertain},
		{"conflict", removalSession{state: vm.CopyReadable, reply: vm.CopyReadable, removeErr: absent}, false, 1, errUncertain},
		{"unknown", removalSession{state: vm.CopyReadable, removeErr: errUnavailable}, false, 1, errUncertain},
		{"close failed", removalSession{state: vm.CopyReadable, removeErr: absent, closeErr: errDenied}, false, 1, errUnavailable},
		{"cancel", removalSession{state: vm.CopyReadable, removeErr: absent}, true, 1, errUncertain},
		{"accepted", removalSession{state: vm.CopyReadable}, false, 1, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ch, d := removalChannel(t, &tc.session, tc.cancel)
			if err := ch.Revoke(t.Context(), d); err != tc.want || tc.session.deletes != tc.deletes {
				t.Fatalf("Revoke = %v deletes = %d", err, tc.session.deletes)
			}
		})
	}
}

func TestRemovalAuthorizationErrorsStayDenied(t *testing.T) {
	for _, mode := range []string{"initial", "action", "native", "recheck"} {
		t.Run(mode, func(t *testing.T) {
			s := &removalSession{state: vm.CopyReadable, removeErr: vm.ErrRemovalNotAttempted}
			ch, d := removalChannel(t, s, false)
			resolve := ch.Controls.Resolve
			n := 0
			ch.Controls.Resolve = func(ctx context.Context, d vm.Delivery) (Grant, error) {
				n++
				g, err := resolve(ctx, d)
				switch mode {
				case "initial":
					return Grant{}, identity.ErrAccessDenied
				case "action":
					g.AllowRemove = false
				case "native":
					g.Access = "Native"
				case "recheck":
					if n == 2 {
						return Grant{}, identity.ErrAccessDenied
					}
				}
				return g, err
			}
			if err := ch.Revoke(t.Context(), d); err == nil || err == vm.ErrRemovalNotAttempted || s.deletes != 0 {
				t.Fatalf("Revoke = %v deletes = %d", err, s.deletes)
			}
		})
	}
	b := Backend{Delete: func(context.Context, string, string) error { return vm.ErrRemovalNotAttempted }}
	if err := b.apply(t.Context(), nil, Grant{}, vm.CleanupEvidence{Platform: vm.CopyReadable}, remove); err != errUncertain {
		t.Fatalf("native error = %v", err)
	}
}
