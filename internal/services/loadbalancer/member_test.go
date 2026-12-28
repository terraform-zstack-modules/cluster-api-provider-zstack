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

package loadbalancer

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/zstack"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/zsvirt"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
)

var _ zstack.EndpointClient = Client{}
var _ zsvirt.EndpointClient = Client{}

func setup(t *testing.T, platform c.Platform) (*Listener, Client, Client, cloud.Member) {
	t.Helper()
	key := network.Key{Scope: c.Scope{Platform: platform, Namespace: "test", ConnectionID: "owner", Project: "project"}, ClusterUID: "cluster", NetworkID: "l3"}
	target := cloud.Target{Key: key, Address: "10.0.0.5", Port: 6443, Owner: "external", Mode: "ExternalTCP", ListenerID: "listener"}
	member := func(id string) cloud.Member {
		return cloud.Member{Binding: c.Binding{Scope: key.Scope, ClusterUID: key.ClusterUID, VMUUID: "vm" + id, MachineUID: "machine" + id}, Address: "10.0.0." + id, NICID: "nic" + id}
	}
	keep, old, next := member("10"), member("11"), member("12")
	grant := cloud.Grant{Target: target, GrantID: "add", Plan: cloud.Plan{ID: "initial", New: next}, ValidUntil: time.Now().Add(time.Hour), Exclusive: true, DelegateMembers: true}
	retire := grant
	retire.GrantID = "delete"
	retire.Plan = cloud.Plan{ID: "retire", Old: old}
	listener, reason := NewListener(cloud.Snapshot{Target: target, PassThrough: true, Exclusive: true, DelegateMembers: true, Members: []cloud.Member{keep, old}}, grant, retire)
	if reason != c.NoFailure {
		t.Fatal(reason)
	}
	return listener, Client{listener, grant}, Client{listener, retire}, keep
}

func changeFor(t *testing.T, cl Client) cloud.Change {
	t.Helper()
	g := cl.Grant
	s, reason := cl.Read(t.Context(), g.Target)
	if reason != c.NoFailure {
		t.Fatal(reason)
	}
	x := cloud.Change{Target: g.Target, GrantID: g.GrantID, Revision: s.Revision, PlanID: g.Plan.ID, Member: g.Plan.Old}
	if g.Plan.New != (cloud.Member{}) {
		x.Member, x.Add = g.Plan.New, true
	}
	return x
}

func TestConcurrentMembers(t *testing.T) {
	for _, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
		l, add, remove, keep := setup(t, platform)
		clients := []Client{add, remove}
		changes := []cloud.Change{changeFor(t, add), changeFor(t, remove)}
		results := make([]c.Reason, 2)
		done := make(chan int, 2)
		for i, cl := range clients {
			go func() {
				results[i] = cl.Apply(t.Context(), changes[i])
				done <- i
			}()
		}
		<-done
		<-done
		i := slices.Index(results, c.Conflict)
		if i < 0 || results[1-i] != c.NoFailure {
			t.Fatalf("missing CAS conflict %v", results)
		}
		retry := clients[i]
		if reason := retry.Apply(t.Context(), changeFor(t, retry)); reason != c.NoFailure {
			t.Fatal(reason)
		}
		snapshot := l.Inventory()
		if snapshot.Target != add.Grant.Target || !slices.Equal(snapshot.Members, []cloud.Member{keep, add.Grant.Plan.New}) {
			t.Fatal("lost unrelated member or changed listener")
		}
		for _, cl := range clients {
			if cl.Apply(t.Context(), changeFor(t, cl)) != c.Conflict {
				t.Fatal("reapplied confirmed change")
			}
		}
		if l.Inventory().Revision != snapshot.Revision {
			t.Fatal("changed on replay")
		}
	}
}

func TestFences(t *testing.T) {
	l, add, remove, _ := setup(t, c.Cloud)
	orig := changeFor(t, add)
	for _, mutate := range []func(*cloud.Change){
		func(x *cloud.Change) { x.Member.Address = "10.0.0.99" },
		func(x *cloud.Change) { x.Add = false },
		func(x *cloud.Change) { x.Target.Key.Scope.Project = "foreign" },
		func(x *cloud.Change) { x.GrantID = remove.Grant.GrantID },
		func(x *cloud.Change) { x.PlanID = "unknown" },
		func(x *cloud.Change) { x.Revision = "stale" },
	} {
		x := orig
		mutate(&x)
		if add.Apply(t.Context(), x) == c.NoFailure {
			t.Fatal("accepted unauthorized change")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	if r := l.Update(ctx, orig.Target, orig.GrantID, func(p *Record) c.Reason {
		p.Snapshot.Members[0] = orig.Member
		cancel()
		return c.NoFailure
	}); r != c.Timeout {
		t.Fatal("committed after cancellation")
	}
	l.Revoke(orig.GrantID)
	if add.Apply(t.Context(), orig) == c.NoFailure || l.Inventory().Revision != orig.Revision || l.Inventory().Members[0] == orig.Member {
		t.Fatal("stale grant or leaked mutation")
	}
}

func TestReplacement(t *testing.T) {
	l, add, remove, keep := setup(t, c.ZSvirt)
	g := add.Grant
	g.Plan.Old = remove.Grant.Plan.Old
	for _, expired := range []bool{true, false} {
		if expired {
			g.ValidUntil = time.Now().Add(-time.Minute)
		} else {
			g.ValidUntil = time.Now().Add(time.Minute)
		}
		store, r := NewListener(l.Inventory(), g)
		if r != c.NoFailure {
			t.Fatal(r)
		}
		cl := Client{store, g}
		if expired {
			if _, why := cl.Resolve(t.Context(), g.Target); why == c.NoFailure {
				t.Fatal("expired delegation")
			}
			continue
		}
		x := changeFor(t, cl)
		y := x
		y.Add, y.Member = false, g.Plan.Old
		if cl.Apply(t.Context(), y) != c.Conflict {
			t.Fatal("removed only approved backend before attaching new")
		}
		if cl.Apply(t.Context(), x) != c.NoFailure {
			t.Fatal("add failed")
		}
		y.Revision = store.Inventory().Revision
		if cl.Apply(t.Context(), y) != c.NoFailure || !slices.Equal(store.Inventory().Members, []cloud.Member{keep, g.Plan.New}) {
			t.Fatal("unexpected cutover inventory")
		}
	}
}

func TestSupersededReplacement(t *testing.T) {
	l, add, remove, keep := setup(t, c.Cloud)
	first := add.Grant
	first.Plan.Old = remove.Grant.Plan.Old
	late := first
	late.GrantID, late.Plan.ID = "other", "competing"
	late.Plan.New.Address, late.Plan.New.NICID = "10.0.0.99", "nic99"
	late.Plan.New.Binding.VMUUID, late.Plan.New.Binding.MachineUID = "vm99", "machine99"
	store, r := NewListener(l.Inventory(), first, late)
	if r != c.NoFailure {
		t.Fatal(r)
	}
	winner, other := Client{store, first}, Client{store, late}
	stale := changeFor(t, other)
	x := changeFor(t, winner)
	if winner.Apply(t.Context(), x) != c.NoFailure {
		t.Fatal("first plan did not attach")
	}
	if other.Apply(t.Context(), changeFor(t, other)) != c.Conflict {
		t.Fatal("second competing replacement attached during overlap")
	}
	x.Add, x.Member, x.Revision = false, first.Plan.Old, store.Inventory().Revision
	if winner.Apply(t.Context(), x) != c.NoFailure {
		t.Fatal("first plan did not remove")
	}
	current := store.Inventory()
	if other.Apply(t.Context(), stale) != c.Conflict || other.Apply(t.Context(), changeFor(t, other)) != c.Conflict {
		t.Fatal("replacement turned into an initial add after the original member disappeared")
	}
	if s := store.Inventory(); s.Revision != current.Revision || !slices.Equal(s.Members, []cloud.Member{keep, first.Plan.New}) {
		t.Fatal("stale plan affected the winning cutover")
	}
}
