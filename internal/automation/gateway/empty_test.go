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

package gateway

import (
	"context"
	"testing"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
)

type probe struct {
	c.Compute
	backend
	rows   []c.Instance
	reason c.Reason
	member cloud.Member
}

func (p probe) LookupVM(context.Context, c.Binding) ([]c.Instance, c.Reason) { return p.rows, p.reason }
func (p probe) Network(_ context.Context, k network.Key) (cloud.EndpointNetwork, c.Reason) {
	return cloud.EndpointNetwork{Type: "L3BasicNetwork", DHCP: true, Userdata: true, Ranges: []network.Range{{NetworkID: k.NetworkID, CIDR: "192.0.2.0/24", Gateway: "192.0.2.1"}}}, c.NoFailure
}
func (p probe) ResolveMember(_ context.Context, _ network.Key, _ c.Operation, r c.Receipt) (cloud.Member, c.Reason) {
	if r.Outcome() != c.Completed {
		return cloud.Member{}, c.InvalidResponse
	}
	return p.member, p.reason
}
func (p probe) VerifyMember(_ context.Context, _ network.Key, m cloud.Member, running bool) c.Reason {
	if m != p.member || running {
		return c.Conflict
	}
	return p.reason
}

func TestOriginalAbsence(t *testing.T) {
	f := startFixture(t, c.Cloud)
	a := f.auth
	a.Target.Action, a.Target.ReadOf = ReadOriginal, CreateVM
	for _, v := range []struct {
		probe           probe
		current, absent bool
	}{
		{probe{reason: c.NotFound}, true, true},
		{probe{reason: c.NotFound}, false, false},
		{probe{reason: c.PermissionUnknown}, true, false},
		{probe{reason: c.NoFailure}, true, false},
		{probe{rows: []c.Instance{{}}, reason: c.NotFound}, true, false},
	} {
		r, err := perform(t.Context(), v.probe, Permit{Authorization: a}, Command{Target: a.Target}, func() bool { return v.current })
		if (err == nil && r == (Result{Outcome: c.Unknown, Reason: c.NotFound})) != v.absent {
			t.Fatal("untrusted absence")
		}
	}
}

func TestBoundMember(t *testing.T) {
	for _, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
		f := startFixture(t, platform)
		a := f.auth
		a.Target.Action, a.Target.ReadOf = ReadOriginal, ResolveMember
		p := probe{member: cloud.Member{Binding: a.Target.Create.Binding, Address: "192.0.2.12", NICID: id(43)}}
		q := Command{Target: a.Target, Member: &MemberQuery{Outcome: c.Completed}}
		for _, old := range []cloud.Member{{}, p.member} {
			q.Member.Old = old
			if !q.valid(a.Site) {
				t.Fatal("denied controlled read")
			}
			out, e := perform(t.Context(), p, permit(a, q), q, func() bool { return true })
			if e != nil || !out.recycleMatches(q.Target) || out.Inventory.Member != p.member {
				t.Fatal("missing NIC evidence")
			}
			out.Recycle = &c.RecycleTarget{}
			if out.recycleMatches(q.Target) {
				t.Fatal("mixed response")
			}
		}
		q.Member.Old.NICID = id(46)
		if _, e := perform(t.Context(), p, permit(a, q), q, func() bool { return true }); e == nil {
			t.Fatal("stale old NIC")
		}
		q.Member.Outcome = c.Accepted
		if q.valid(a.Site) {
			t.Fatal("accepted unconfirmed operation")
		}
	}
}
