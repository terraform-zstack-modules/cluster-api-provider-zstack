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
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
)

type testListener struct {
	grant   EndpointGrant
	current EndpointSnapshot
	writes  []EndpointChange
	health  []string
}

func (l *testListener) Read(_ context.Context, t EndpointTarget) (EndpointSnapshot, c.Reason) {
	if t != l.current.Target {
		return EndpointSnapshot{}, c.ScopeMismatch
	}
	snap := l.current
	snap.Members = slices.Clone(snap.Members)
	return snap, c.NoFailure
}

func (l *testListener) Apply(_ context.Context, ch EndpointChange) c.Reason {
	l.writes = append(l.writes, ch)
	p := l.grant.Plan
	if !l.grant.DelegateMembers || ch.Target != l.current.Target || ch.GrantID != l.grant.GrantID ||
		ch.Revision != l.current.Revision || ch.PlanID != p.ID {
		return c.PermissionDenied
	}
	if ch.Add && ch.Member == p.New {
		l.current.Members = append(l.current.Members, p.New)
	} else if !ch.Add && ch.Member == p.Old {
		l.current.Members = slices.DeleteFunc(l.current.Members, func(m EndpointMember) bool { return m == p.Old })
	} else {
		return c.Conflict
	}
	l.current.Revision = strconv.Itoa(len(l.writes) + 1)
	return c.NoFailure
}

func (f *endpointFixture) listener() *testListener {
	target := EndpointTarget{Key: f.key, Mode: "ExternalTCP", ServerVersion: "1.2.0.62", ReservationID: "reservation",
		FrontendID: "external", ListenerID: "api", Owner: "operator", Address: "192.0.2.11", Port: 6443}
	old := EndpointMember{Binding: f.request().Operation.Binding, NICID: userID, Address: oldIP}
	next := EndpointMember{Binding: old.Binding, NICID: taskID, Address: newIP}
	next.Binding.MachineUID = nextUID
	next.Binding.VMUUID = otherID
	grant := EndpointGrant{Target: target, GrantID: "grant", Plan: EndpointPlan{ID: "change", Old: old, New: next},
		ValidUntil: time.Now().Add(time.Hour), ManagementCIDR: "198.51.100.0/24", NodeCIDR: "192.0.2.0/24",
		PodCIDR: "10.240.0.0/16", ServiceCIDR: "10.96.0.0/12", Reserved: "192.0.2.8/29", IPSAN: target.Address,
		Exclusive: true, ManagementRoute: true, NodeReturnRoute: true, HealthRoute: true, DelegateMembers: true}
	return &testListener{grant: grant, current: EndpointSnapshot{Target: target, GrantID: grant.GrantID, Revision: "1",
		PassThrough: true, Exclusive: true, DelegateMembers: true, Members: []EndpointMember{old}}}
}

func (l *testListener) controls() EndpointControls {
	return EndpointControls{Client: l, Resolve: func(context.Context, EndpointTarget) (EndpointGrant, c.Reason) { return l.grant, c.NoFailure },
		Healthy: func(_ context.Context, t EndpointTarget, ip string) c.Reason {
			if t != l.current.Target || (ip != t.Address && ip != l.grant.Plan.New.Address) {
				return c.Conflict
			}
			l.health = append(l.health, ip)
			return c.NoFailure
		}}
}

func TestZSvirtEndpointReplacement(t *testing.T) {
	f := newEndpointFixture(t)
	f.oldState = memberStopped
	l := f.listener()
	target, p := l.grant.Target, l.grant.Plan
	f.run(t, func(ctx context.Context, compute c.Compute) {
		e := NewEndpoint(compute, l.controls())
		if r := e.Preflight(ctx, target); r != c.NoFailure {
			t.Fatal(r)
		}
		for step := range 3 {
			done, r := e.Reconcile(ctx, target, p)
			if r != c.NoFailure || done != (step == 2) || len(l.writes) != min(step+1, 2) {
				t.Fatalf("step %d: %v, %v", step, done, r)
			}
			if step == 0 && !slices.Equal(l.current.Members, []EndpointMember{p.Old, p.New}) {
				t.Fatal("old backend removed early")
			}
		}
		if !slices.Equal(l.current.Members, []EndpointMember{p.New}) || l.current.Target != target ||
			!l.writes[0].Add || l.writes[1].Add || !slices.Contains(l.health, target.Address) || !slices.Contains(l.health, p.New.Address) {
			t.Fatal("listener identity or change order violated")
		}
	})
}

func TestZSvirtEndpointRevocation(t *testing.T) {
	for name, change := range map[string]func(*endpointFixture, *testListener){
		"route": func(_ *endpointFixture, l *testListener) { l.grant.NodeReturnRoute = false },
		"authority": func(_ *endpointFixture, l *testListener) {
			l.grant.DelegateMembers = false
			l.current.DelegateMembers = false
		},
		"role": func(f *endpointFixture, _ *testListener) { f.account.policy.Policies = nil },
		"network": func(f *endpointFixture, _ *testListener) {
			f.network = strings.Replace(f.network, endpointBasic, "PortGroup", 1)
		},
		"userdata": func(f *endpointFixture, _ *testListener) {
			f.network = strings.Replace(f.network, "Userdata", "DNS", 1)
		},
		"dhcp": func(f *endpointFixture, _ *testListener) { f.network = strings.Replace(f.network, "DHCP", "DNS", 1) },
		"pool expansion": func(f *endpointFixture, _ *testListener) {
			f.pool = strings.Replace(f.pool, "192.0.2.100", "192.0.2.8", 1)
			f.network = strings.Replace(f.network, poolJSON, f.pool, 1)
		},
		"owner":          func(f *endpointFixture, _ *testListener) { f.accountOwner = otherID },
		"marker":         func(f *endpointFixture, _ *testListener) { f.tagSuffix = "-foreign" },
		"NIC":            func(f *endpointFixture, _ *testListener) { f.nicState = "disable" },
		"address reused": func(_ *endpointFixture, l *testListener) { l.grant.Plan.New.Address = "192.0.2.105" },
		"unexpected NIC": func(_ *endpointFixture, l *testListener) { l.grant.Plan.New.NICID = imageID },
		"listener":       func(_ *endpointFixture, l *testListener) { l.current.Target.ListenerID = "replacement" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newEndpointFixture(t)
			l := f.listener()
			target := l.grant.Target
			f.run(t, func(ctx context.Context, compute c.Compute) {
				e := NewEndpoint(compute, l.controls())
				if reason := e.Preflight(ctx, target); reason != c.NoFailure {
					t.Fatal(reason)
				}
				change(f, l)
				done, r := e.Reconcile(ctx, target, l.grant.Plan)
				if done || r == c.NoFailure || len(l.writes) != 0 || f.writes.Load() != 0 || !slices.Equal(l.current.Members, []EndpointMember{l.grant.Plan.Old}) {
					t.Fatal("changed untrusted endpoint or backend")
				}
			})
		})
	}
}

func TestZSvirtModeChangeBeforeApply(t *testing.T) {
	f := newEndpointFixture(t)
	l := f.listener()
	controls := l.controls()
	controls.Healthy = func(context.Context, EndpointTarget, string) c.Reason {
		f.network = strings.Replace(f.network, endpointBasic, "PortGroup", 1)
		return c.NoFailure
	}
	f.run(t, func(ctx context.Context, compute c.Compute) {
		done, r := NewEndpoint(compute, controls).Reconcile(ctx, l.grant.Target, l.grant.Plan)
		if done || r != c.Unsupported || len(l.writes) != 0 {
			t.Fatal("wrote after change to unsupported network")
		}
	})
}

func TestZSvirtEndpointLateChange(t *testing.T) {
	for name, change := range map[string]func(*endpointFixture){
		"pool drift outside reservation": func(f *endpointFixture) {
			f.pool = strings.Replace(f.pool, "192.0.2.199", "192.0.2.198", 1)
			f.network = strings.Replace(f.network, poolJSON, f.pool, 1)
		},
		"backend stopped":          func(f *endpointFixture) { f.newState = memberStopped },
		"account changed":          func(f *endpointFixture) { f.accountOwner = otherID },
		"range permission revoked": func(f *endpointFixture) { p := f.account.policy.Policies; f.account.policy.Policies = p[:len(p)-1] },
	} {
		t.Run(name, func(t *testing.T) {
			f := newEndpointFixture(t)
			l := f.listener()
			l.current.Members = append(l.current.Members, l.grant.Plan.New)
			controls := l.controls()
			calls := 0
			controls.Healthy = func(context.Context, EndpointTarget, string) c.Reason {
				calls++
				if calls == 2 {
					change(f)
				}
				return c.NoFailure
			}
			f.run(t, func(ctx context.Context, compute c.Compute) {
				done, r := NewEndpoint(compute, controls).Reconcile(ctx, l.grant.Target, l.grant.Plan)
				if done || calls != 2 || r == c.NoFailure || len(l.writes) != 0 {
					t.Fatal("withdrew original member after a late change")
				}
			})
		})
	}
}

func TestZSvirtReadOnlyEndpoint(t *testing.T) {
	f := newEndpointFixture(t)
	l := f.listener()
	l.grant.DelegateMembers = false
	l.current.DelegateMembers = false
	f.run(t, func(ctx context.Context, compute c.Compute) {
		e := NewEndpoint(compute, l.controls())
		target := l.grant.Target
		if e.Preflight(ctx, target) == c.NoFailure {
			t.Fatal("accepted unrelated member")
		}
		l.current.Members = []EndpointMember{l.grant.Plan.New}
		if e.Preflight(ctx, target) != c.NoFailure || len(l.health) != 2 {
			t.Fatal("failed to confirm read-only route")
		}
		f.newState = memberStopped
		if e.Preflight(ctx, target) == c.NoFailure || len(l.health) != 2 || len(l.writes) != 0 {
			t.Fatal("read-only accepted stopped backend")
		}
	})
}

func TestResolveCreatedMember(t *testing.T) {
	const syncCreate = "synchronous create"
	const wrongJob = "bad job identifier"
	const pendingCreate = "create pending"
	const foreignCluster = "foreign cluster"
	const permissionLost = "permission lost"
	for _, mode := range []string{"ready", syncCreate, wrongJob, pendingCreate, foreignCluster, permissionLost, "twoTargetNICs", "stoppedVM", "replacedNIC", "gateway", "wrongTag"} {
		t.Run(mode, func(t *testing.T) {
			f := newEndpointFixture(t)
			l := f.listener()
			k, m := l.grant.Target.Key, l.grant.Plan.New
			var reads atomic.Int32
			serve := f.extra
			f.extra = func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != api+vmPath {
					serve(w, r)
					return
				}
				rec := httptest.NewRecorder()
				serve(rec, r)
				row := rec.Body.String()
				count := reads.Add(1)
				switch mode {
				case "twoTargetNICs":
					row = strings.Replace(row, `"vmNics":[`, `"vmNics":[{"uuid":"abababababababababababababababab","vmInstanceUuid":"`+m.Binding.VMUUID+`","l3NetworkUuid":"`+networkID+`","ip":"`+oldIP+`","state":"enable"},`, 1)
				case "stoppedVM":
					row = strings.Replace(row, "Running", "Stopped", 1)
				case "replacedNIC":
					if count > 1 {
						row = strings.Replace(row, m.NICID, "abababababababababababababababab", 1)
					}
				case "gateway":
					row = strings.Replace(row, m.Address, "192.0.2.1", 1)
				}
				_, _ = io.WriteString(w, row)
			}
			f.run(t, func(ctx context.Context, compute c.Compute) {
				op := c.Operation{Binding: m.Binding, Action: c.Create, ID: taskID}
				receipt := c.NewReceipt(c.Completed, taskID, c.NoFailure)
				switch mode {
				case syncCreate:
					receipt = c.NewReceipt(c.Completed, "", c.NoFailure)
				case wrongJob:
					receipt = c.NewReceipt(c.Completed, "abababababababababababababababab", c.NoFailure)
				case pendingCreate:
					receipt = c.NewReceipt(c.Accepted, taskID, c.NoFailure)
				case foreignCluster:
					op.Binding.ClusterUID = "other-cluster"
				case permissionLost:
					f.account.policy.Policies = nil
				case "wrongTag":
					op.Binding.MachineUID = "wrong"
				}
				got, r := compute.(interface {
					ResolveMember(context.Context, network.Key, c.Operation, c.Receipt) (EndpointMember, c.Reason)
				}).ResolveMember(ctx, k, op, receipt)
				if mode == "ready" || mode == syncCreate {
					if r != c.NoFailure || got != m || reads.Load() < 2 {
						t.Fatalf("missing live recheck: %v, reads %d", r, reads.Load())
					}
				} else if r == c.NoFailure || got != (EndpointMember{}) {
					t.Fatal("untrusted member returned")
				}
				if (mode == wrongJob || mode == pendingCreate || mode == foreignCluster || mode == permissionLost) && reads.Load() != 0 {
					t.Fatal("unauthorized VM read")
				}
			})
		})
	}
}
