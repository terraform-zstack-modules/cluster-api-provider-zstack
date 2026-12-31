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
	"fmt"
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

const (
	otherMember = "10.20.0.88"
	backendA    = "10.20.0.101"
	backendB    = "10.20.0.102"
	poolRow     = `{"l3NetworkUuid":"44444444444444444444444444444444","networkCidr":"10.20.0.0/24","ipVersion":4,
 "startIp":"10.20.0.100","endIp":"10.20.0.200","gateway":"10.20.0.1"}`
)

type listener struct {
	t           *testing.T
	grant       EndpointGrant
	state       EndpointSnapshot
	writes      []EndpointChange
	probes      []string
	unhealthy   string
	lost, stale bool
}

func (l *listener) Read(_ context.Context, target EndpointTarget) (EndpointSnapshot, c.Reason) {
	if target != l.grant.Target {
		l.t.Fatal("read unrelated frontend")
	}
	s := l.state
	s.Members = slices.Clone(s.Members)
	return s, c.NoFailure
}

func (l *listener) Apply(_ context.Context, change EndpointChange) c.Reason {
	if change.Target != l.grant.Target || change.PlanID != l.grant.Plan.ID || change.GrantID != l.state.GrantID ||
		!l.state.DelegateMembers || change.Revision != l.state.Revision {
		l.t.Fatal("unfenced listener mutation")
	}
	if l.stale {
		l.stale = false
		l.state.Revision = "concurrent"
		l.state.Members = append(l.state.Members, EndpointMember{Address: otherMember})
		return c.Conflict
	}
	if change.Add {
		if change.Member != l.grant.Plan.New || slices.Contains(l.state.Members, change.Member) {
			l.t.Fatal("wrong addition")
		}
		l.state.Members = append(l.state.Members, change.Member)
	} else {
		i := slices.Index(l.state.Members, change.Member)
		if i < 0 || change.Member != l.grant.Plan.Old {
			l.t.Fatal("wrong removal")
		}
		l.state.Members = slices.Delete(l.state.Members, i, i+1)
	}
	l.writes = append(l.writes, change)
	l.state.Revision = strconv.Itoa(len(l.writes))
	if l.lost {
		l.lost = false
		return c.Timeout
	}
	return c.NoFailure
}

func (l *listener) controls() EndpointControls {
	return EndpointControls{Client: l, Resolve: func(context.Context, EndpointTarget) (EndpointGrant, c.Reason) {
		return l.grant, c.NoFailure
	}, Healthy: func(_ context.Context, target EndpointTarget, address string) c.Reason {
		if target != l.grant.Target {
			l.t.Fatal("changed client endpoint")
		}
		l.probes = append(l.probes, address)
		if l.unhealthy == address {
			return c.Timeout
		}
		return c.NoFailure
	}}
}

func frontendFixture(t *testing.T) (*fixture, *listener) {
	t.Helper()
	f := newFixture()
	old := f.request().Operation.Binding
	next := old
	next.VMUUID = otherID
	next.MachineUID = "replacement"
	p := EndpointPlan{ID: "replace", Old: EndpointMember{Binding: old, NICID: userID, Address: backendA},
		New: EndpointMember{Binding: next, NICID: taskID, Address: backendB}}
	target := EndpointTarget{Key: network.Key{Scope: old.Scope, ClusterUID: old.ClusterUID, NetworkID: networkID},
		Mode: "ExternalTCP", ServerVersion: "verified", ReservationID: "reserved", FrontendID: "external",
		ListenerID: "api", Owner: "admin", Address: hostIP, Port: 6443}
	g := EndpointGrant{Target: target, Plan: p, ValidUntil: time.Now().Add(time.Hour), GrantID: "authorization",
		ManagementCIDR: "10.10.0.0/24", NodeCIDR: "10.20.0.0/24", Reserved: "10.20.0.8/29",
		PodCIDR: "10.32.0.0/16", ServiceCIDR: "10.96.0.0/16", IPSAN: hostIP, Exclusive: true,
		ManagementRoute: true, NodeReturnRoute: true, HealthRoute: true, DelegateMembers: true}
	l := &listener{t: t, grant: g, state: EndpointSnapshot{Target: target, GrantID: g.GrantID, Revision: "start",
		PassThrough: true, Exclusive: true, DelegateMembers: true, Members: []EndpointMember{p.Old}}}
	f.network = strings.Replace(f.network, `"networkServices":`, `"type":"L3BasicNetwork","category":"Private",
 "ipVersion":4,"system":false,"enableIPAM":true,"ipRanges":[`+poolRow+`],"networkServices":`, 1)
	f.extra = func(w http.ResponseWriter, r *http.Request) { serveEndpoint(t, p, w, r) }
	return f, l
}

func serveEndpoint(t *testing.T, p EndpointPlan, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		t.Error("unexpected Cloud mutation")
		return
	}
	q := r.URL.Query().Get("q")
	if r.URL.Path == api+"l3-networks/ip-ranges" && q == "l3NetworkUuid="+networkID {
		_, _ = fmt.Fprint(w, `{"inventories":[`+poolRow+`]}`)
		return
	}
	for _, m := range []EndpointMember{p.Old, p.New} {
		id := m.Binding.VMUUID
		switch r.URL.Path + "?" + q {
		case api + vmPath + "?uuid=" + id:
			_, _ = fmt.Fprintf(w, `{"inventories":[{"uuid":%q,"state":"Running","vmNics":[{"uuid":%q,"state":"enable",
 "vmInstanceUuid":%q,"l3NetworkUuid":%q,"ip":%q}]}]}`, id, m.NICID, id, networkID, m.Address)
			return
		case api + "accounts/resources/refs?resourceUuid=" + id:
			_, _ = fmt.Fprintf(w, `{"inventories":[{"resourceUuid":%q,"resourceType":"VmInstanceVO","accountUuid":%q}]}`, id, accountID)
			return
		case api + "user-tags?resourceUuid=" + id:
			_, _ = fmt.Fprintf(w, `{"inventories":[{"resourceUuid":%q,"resourceType":"VmInstanceVO","tag":%q}]}`, id, marker(m.Binding))
			return
		}
	}
	t.Error("unscoped Cloud inventory read")
	w.WriteHeader(http.StatusForbidden)
}

func TestExternalSwitch(t *testing.T) {
	f, l := frontendFixture(t)
	f.run(t, func(ctx context.Context, s c.Compute) {
		e := NewEndpoint(s, l.controls())
		target, p := l.grant.Target, l.grant.Plan
		if e.Preflight(ctx, target) != c.NoFailure {
			t.Fatal("valid frontend rejected")
		}
		step := func(want bool, why c.Reason, writes int) {
			t.Helper()
			done, r := e.Reconcile(ctx, target, p)
			if r != why || done != want || len(l.writes) != writes || l.state.Target != target {
				t.Fatalf("unexpected convergence: done=%v reason=%d writes=%d", done, r, len(l.writes))
			}
		}
		l.unhealthy = backendB
		step(false, c.Timeout, 0)
		l.unhealthy = ""
		l.stale = true
		step(false, c.Conflict, 0)
		l.lost = true
		step(false, c.Timeout, 1)
		l.unhealthy = hostIP
		step(false, c.Timeout, 1)
		if !slices.Contains(l.state.Members, p.Old) {
			t.Fatal("old backend removed before verification")
		}
		l.unhealthy = ""
		step(false, c.NoFailure, 2)
		step(true, c.NoFailure, 2)
		if !l.writes[0].Add || l.writes[1].Add || !slices.Contains(l.probes, hostIP) ||
			!slices.Equal(l.state.Members, []EndpointMember{{Address: otherMember}, p.New}) {
			t.Fatal("foreign member changed")
		}
		l.grant.Plan = EndpointPlan{ID: "withdraw", Old: p.New}
		l.grant.GrantID = "withdrawal"
		l.state.GrantID = l.grant.GrantID
		step(false, c.PermissionDenied, 2)
		p = l.grant.Plan
		step(false, c.NoFailure, 3)
		step(true, c.NoFailure, 3)
		step(true, c.NoFailure, 3)
		if !slices.Equal(l.state.Members, []EndpointMember{{Address: otherMember}}) {
			t.Fatal("external resource lost")
		}
	})
}

func TestExternalBinding(t *testing.T) {
	f, l := frontendFixture(t)
	l.grant.Plan.Old = EndpointMember{}
	l.state.Members = []EndpointMember{}
	f.run(t, func(ctx context.Context, s c.Compute) {
		e := NewEndpoint(s, l.controls())
		target, p := l.grant.Target, l.grant.Plan
		if e.Preflight(ctx, target) != c.NoFailure || len(l.probes) != 0 {
			t.Fatal("preflight required a running machine")
		}
		done, r := e.Reconcile(ctx, target, p)
		if done || r != c.NoFailure || len(l.writes) != 1 {
			t.Fatal("attach did not require readback")
		}
		l.state.DelegateMembers = false
		l.grant.DelegateMembers = false
		if e.Preflight(ctx, target) != c.NoFailure {
			t.Fatal("read-only preflight failed")
		}
		if ok, r := e.Reconcile(ctx, target, p); !ok || r != c.NoFailure {
			t.Fatal("read-only verification failed")
		}
		l.state.Members = []EndpointMember{{Address: otherMember}}
		if e.Preflight(ctx, target) == c.NoFailure {
			t.Fatal("foreign read-only mapping accepted")
		}
		if ok, r := e.Reconcile(ctx, target, p); ok || r != c.PermissionDenied || len(l.writes) != 1 {
			t.Fatal("read-only mutation")
		}
	})
}

func TestEndpointRejected(t *testing.T) {
	for name, change := range map[string]func(*fixture, *listener){
		"vpc": func(f *fixture, _ *listener) {
			f.network = strings.Replace(f.network, "L3BasicNetwork", "L3VpcNetwork", 1)
		},
		"unverified L3": func(f *fixture, _ *listener) {
			f.network = strings.Replace(f.network, `"system":false`, `"system":null`, 1)
		},
		"range drift":         func(f *fixture, _ *listener) { f.network = strings.Replace(f.network, "10.20.0.200", "10.20.0.201", 1) },
		"foreign NIC":         func(_ *fixture, l *listener) { l.grant.Plan.New.NICID = imageID },
		"foreign owner":       func(_ *fixture, l *listener) { l.grant.Plan.New.Binding.MachineUID = "wrong-owner" },
		"late update":         func(_ *fixture, l *listener) { l.state.GrantID = "expired-grant" },
		"external owner":      func(_ *fixture, l *listener) { l.state.Members[0].Binding.Scope.Project = "other-project" },
		"duplicate member":    func(_ *fixture, l *listener) { l.state.Members = append(l.state.Members, l.grant.Plan.Old) },
		"stale permission":    func(_ *fixture, l *listener) { l.state.DelegateMembers = false },
		"frontend changed":    func(_ *fixture, l *listener) { l.state.Target.ListenerID = "changed" },
		"TLS termination":     func(_ *fixture, l *listener) { l.state.PassThrough = false },
		"missing members":     func(_ *fixture, l *listener) { l.state.Members = nil },
		"wrong address":       func(_ *fixture, l *listener) { l.grant.Plan.New.Address = hostIP },
		"network overlap":     func(_ *fixture, l *listener) { l.grant.PodCIDR = l.grant.NodeCIDR },
		"reservation":         func(_ *fixture, l *listener) { l.grant.Reserved = l.grant.NodeCIDR },
		"wrong SAN":           func(_ *fixture, l *listener) { l.grant.IPSAN = backendB },
		"old version":         func(_ *fixture, l *listener) { l.grant.ValidUntil = time.Unix(1, 0) },
		"missing return path": func(_ *fixture, l *listener) { l.grant.NodeReturnRoute = false },
	} {
		t.Run(name, func(t *testing.T) {
			f, l := frontendFixture(t)
			change(f, l)
			f.run(t, func(ctx context.Context, s c.Compute) {
				done, r := NewEndpoint(s, l.controls()).Reconcile(ctx, l.grant.Target, l.grant.Plan)
				if done || r == c.NoFailure || len(l.writes) != 0 {
					t.Fatal("unverified operation admitted")
				}
			})
		})
	}
}

// Change only the live API response after a slow health check, keeping the
// administrator registration and the initial successful session intact.
type changedInventory struct {
	http.RoundTripper
	path, from, to string
}

func (d changedInventory) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := d.RoundTripper.RoundTrip(r)
	if err != nil || r.URL.Path != api+d.path {
		return resp, err
	}
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}
	updated := strings.Replace(string(raw), d.from, d.to, 1)
	resp.Body = io.NopCloser(strings.NewReader(updated))
	resp.ContentLength = int64(len(updated))
	return resp, nil
}

func TestEndpointLateChanges(t *testing.T) {
	for _, tc := range []struct{ name, path, from, to string }{
		{"L3", "l3-networks", "L3BasicNetwork", "PortGroup"},
		{"permissions", "accounts/permissions/actions", `"Allow"`, `"Deny"`},
		{"NIC", vmPath, backendB, "10.20.0.150"},
		{"VM stopped", vmPath, runningMember, stoppedMember},
		{"owner", "accounts/resources/refs", accountID, otherID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, l := frontendFixture(t)
			f.run(t, func(ctx context.Context, compute c.Compute) {
				ctrl := l.controls()
				client := compute.(*session).client
				original := client.Transport
				defer func() { client.Transport = original }()
				var probes int
				ctrl.Healthy = func(context.Context, EndpointTarget, string) c.Reason {
					probes++
					client.Transport = changedInventory{original, tc.path, tc.from, tc.to}
					return c.NoFailure
				}
				done, r := NewEndpoint(compute, ctrl).Reconcile(ctx, l.grant.Target, l.grant.Plan)
				if done || r == c.NoFailure || len(l.writes) != 0 || probes != 1 {
					t.Fatal("late inventory change not blocked")
				}
			})
		})
	}
}

func TestStoppedMemberRemoval(t *testing.T) {
	f, l := frontendFixture(t)
	f.run(t, func(ctx context.Context, compute c.Compute) {
		client := compute.(*session).client
		original := client.Transport
		defer func() { client.Transport = original }()
		client.Transport = changedInventory{original, vmPath, runningMember, stoppedMember}
		e := NewEndpoint(compute, l.controls())
		target := l.grant.Target
		if done, r := e.Reconcile(ctx, target, l.grant.Plan); done || r == c.NoFailure || len(l.writes) != 0 || len(l.probes) != 0 {
			t.Fatal("stopped candidate reached the health probe")
		}
		l.grant.Plan.New = EndpointMember{}
		if done, r := e.Reconcile(ctx, target, l.grant.Plan); done || r != c.NoFailure || len(l.writes) != 1 || l.writes[0].Add {
			t.Fatal("cannot withdraw a stopped member")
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
			f, l := frontendFixture(t)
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
					row = strings.Replace(row, `"vmNics":[`, `"vmNics":[{"uuid":"abababababababababababababababab","vmInstanceUuid":"`+m.Binding.VMUUID+`","l3NetworkUuid":"`+networkID+`","ip":"`+backendA+`","state":"enable"},`, 1)
				case "stoppedVM":
					row = strings.Replace(row, "Running", "Stopped", 1)
				case "replacedNIC":
					if count > 1 {
						row = strings.Replace(row, m.NICID, "abababababababababababababababab", 1)
					}
				case "gateway":
					row = strings.Replace(row, m.Address, "10.20.0.1", 1)
				}
				_, _ = io.WriteString(w, row)
			}
			f.run(t, func(ctx context.Context, compute c.Compute) {
				op := c.Operation{Binding: m.Binding, Action: c.Create, ID: "abababababababababababababababab"}
				receipt := c.NewReceipt(c.Completed, taskID, c.NoFailure)
				switch mode {
				case syncCreate:
					receipt = c.NewReceipt(c.Completed, "", c.NoFailure)
				case wrongJob:
					receipt = c.NewReceipt(c.Completed, "job", c.NoFailure)
				case pendingCreate:
					receipt = c.NewReceipt(c.Accepted, taskID, c.NoFailure)
				case foreignCluster:
					op.Binding.ClusterUID = "other-cluster"
				case permissionLost:
					delete(f.permission, "synthetic.vm.retire")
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
