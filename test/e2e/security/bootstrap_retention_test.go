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

package security

import (
	"testing"
	"time"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

type readback struct {
	At                                                 time.Time
	Tag, Guest, Boot, Node, Secret, Version, Authority string
	Joins                                              int
}

type retention struct {
	Cluster, Machine, VM, Marker, Provider, ObservedProvider, NodeRef string
	AddressAt, ConsumedAt, FailedAt, RetryAt, ConfirmedAt             time.Time
	Failure, Result                                                   string
	Deliveries, RemovalAttempts                                       int
	NeighborUnchanged, NoEarlyRemoval, NoPrematureSuccess             bool
	MaintenanceApproved                                               bool
	Waiting, Before, Hot, After, Restart                              readback
}

func (r readback) checked(ref readback, node string, expectedPresent bool) bool {
	state := absent
	if expectedPresent {
		state = present
	}
	return r.Tag == state && r.Guest == state && r.Node == node && r.Secret == ref.Secret && r.Version == ref.Version &&
		r.Authority == ref.Authority && r.Joins == 1
}

func (m retention) valid(ids seen) bool {
	if !ids.add(m.Machine, m.VM, m.Marker, m.Provider, m.NodeRef, m.Before.Secret, m.Before.Version, m.Before.Authority,
		m.Before.Boot, m.After.Boot, m.Restart.Boot) || m.Provider != m.ObservedProvider {
		return false
	}
	if m.Deliveries != 1 || m.RemovalAttempts != 2 || !m.NoEarlyRemoval || !m.NoPrematureSuccess || !m.NeighborUnchanged ||
		m.Failure != vm.CleanupFailed || m.Result != vm.CleanupConfirmed {
		return false
	}
	previous := m.AddressAt
	if previous.IsZero() {
		return false
	}
	for _, at := range []time.Time{m.Waiting.At, m.ConsumedAt, m.Before.At, m.FailedAt, m.RetryAt,
		m.Hot.At, m.After.At, m.ConfirmedAt, m.Restart.At} {
		if !at.After(previous) {
			return false
		}
		previous = at
	}
	return m.Before.checked(m.Before, m.NodeRef, true) && m.After.checked(m.Before, m.NodeRef, false) &&
		m.maintenance() &&
		m.Restart.checked(m.Before, m.NodeRef, false)
}

func (m retention) maintenance() bool {
	waiting, hot := m.Before, m.Before
	waiting.At, waiting.Node, waiting.Joins = m.Waiting.At, "", 0
	hot.At, hot.Tag = m.Hot.At, absent
	return m.MaintenanceApproved && waiting == m.Waiting && hot == m.Hot
}

func (c campaign) retained(ids seen) bool {
	count := map[string]int{}
	for _, m := range c.Machines {
		if !m.valid(ids) {
			return false
		}
		count[m.Cluster]++
	}
	for _, d := range c.Target.Domains {
		if count[d.Cluster] < 1 {
			return false
		}
		delete(count, d.Cluster)
	}
	return len(count) == 0
}

func machine(cluster string, n int) retention {
	at := func(i int64) time.Time { return time.Unix(i, 0) }
	before := readback{at(3), present, present, token(n + 5), token(n + 4), token(n + 6),
		token(n + 7), token(n + 8), 1}
	waiting, hot := before, before
	waiting.At, waiting.Node, waiting.Joins = at(1), "", 0
	hot.At, hot.Tag = at(6), absent
	after := before
	after.Boot = token(n + 10)
	after.At, after.Tag, after.Guest = at(7), absent, absent
	restart := after
	restart.At, restart.Boot = at(9), token(n+9)
	return retention{cluster, token(n), token(n + 1), token(n + 2), token(n + 3), token(n + 3), token(n + 4),
		at(0), at(2), at(4), at(5), at(8), vm.CleanupFailed, vm.CleanupConfirmed, 1, 2, true, true, true,
		true, waiting, before, hot, after, restart}
}

func TestBootstrapRetention(t *testing.T) {
	for _, platform := range []string{cloudPlatform, virtPlatform} {
		c := fixture()
		c.Target.Platform = platform
		if !c.valid(c.Target) {
			t.Fatal("valid evidence rejected")
		}
	}
	for i, change := range []func(*retention){
		func(m *retention) { m.ConsumedAt = m.AddressAt },
		func(m *retention) { m.MaintenanceApproved = false },
		func(m *retention) { m.After.Boot = m.Before.Boot },
		func(m *retention) { m.Waiting.Tag = absent },
		func(m *retention) { m.Hot.Guest = absent },
		func(m *retention) { m.NoEarlyRemoval = false },
		func(m *retention) { m.Deliveries++ },
		func(m *retention) { m.RemovalAttempts-- },
		func(m *retention) { m.Failure = m.Result },
		func(m *retention) { m.NoPrematureSuccess = false },
		func(m *retention) { m.After.Tag = "Unknown" },
		func(m *retention) { m.After.Guest = present },
		func(m *retention) { m.Restart.Node = token(80) },
		func(m *retention) { m.Restart.Boot = m.After.Boot },
		func(m *retention) { m.Restart.Joins++ },
		func(m *retention) { m.Restart.Version = token(79) },
		func(m *retention) { m.After.Authority = token(66) },
		func(m *retention) { m.NeighborUnchanged = false },
		func(m *retention) { m.ObservedProvider = token(65) },
		func(m *retention) { m.Marker = token(7) },
	} {
		c := fixture()
		change(&c.Machines[0])
		if c.valid(c.Target) {
			t.Errorf("invalid retention case %d accepted", i)
		}
	}
}
