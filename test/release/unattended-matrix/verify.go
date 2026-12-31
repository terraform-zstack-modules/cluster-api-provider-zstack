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

// Package matrix releases only the intersection of a sealed candidate and two
// independently checkpointed site histories.
package matrix

import (
	"crypto/sha256"
	"fmt"
	"io"
	"time"

	u "github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/unattended"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/unattended/site"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/release/v03/seal"
)

type Row struct {
	Retained                                           []string
	Platform, ServerVersion, SDK, Kubernetes, Endpoint string
	Candidate, Manager, Node, Template, Head           string
	Streak, Samples, Failed                            int
	P95, Maximum                                       time.Duration
	Interruptions                                      []time.Duration
}

type opener func(string) (io.ReadCloser, error)

func (open opener) matches(pin string) bool {
	r, err := open(pin)
	if err != nil || r == nil {
		return false
	}
	h := sha256.New()
	const limit = 16 << 20
	n, err := io.Copy(h, io.LimitReader(r, limit+1))
	return r.Close() == nil && err == nil && n > 0 && n <= limit && fmt.Sprintf("sha256:%x", h.Sum(nil)) == pin
}

func summarize(idx seal.Index, approved string, open opener, r site.Result) (Row, error) {
	p, a, s := r.Plan, r.Report, r.Special
	if len(r.Retained) != len(a.Rounds) || len(r.Origins) == 0 || p.Candidate != approved ||
		!idx.Matches(p.Platform, p.SiteUID, p.ConnectionID, p.Project, p.ServerVersion, p.SDK,
			p.Kubernetes, p.Endpoint, p.Manager, p.Node, p.Template, p.From, p.Until) ||
		a.Platform != p.Platform || a.Streak < 3 || a.Samples < 48 ||
		a.Maximum > time.Minute || a.P95 > a.Maximum || len(s.Cases) != 6 {
		return Row{}, u.ErrEvidence
	}
	for _, pin := range r.Origins {
		if !open.matches(pin) {
			return Row{}, u.ErrEvidence
		}
	}
	for _, c := range s.Cases {
		if !open.matches(c.Origin) || !open.matches(c.Recovery) {
			return Row{}, u.ErrEvidence
		}
	}
	row := Row{Retained: r.Retained,
		Platform: p.Platform, ServerVersion: p.ServerVersion, SDK: p.SDK, Kubernetes: p.Kubernetes,
		Endpoint:  p.Endpoint,
		Candidate: approved, Manager: p.Manager, Node: p.Node, Template: p.Template, Head: a.Head,
		Streak: a.Streak, Samples: a.Samples, P95: a.P95, Maximum: a.Maximum}
	for _, round := range a.Rounds {
		if round.Outcome != "Passed" {
			row.Failed++
		}
	}
	if len(a.Rounds)-row.Failed != len(s.Interruptions) || len(s.Interruptions) != len(s.InterruptionNanos) {
		return Row{}, u.ErrEvidence
	}
	for j, o := range s.Interruptions {
		if !open.matches(o.Origin) {
			return Row{}, u.ErrEvidence
		}
		row.Interruptions = append(row.Interruptions, time.Duration(s.InterruptionNanos[j]))
	}
	return row, nil
}

func (open opener) confirms(o site.Outage) bool {
	r, err := open(o.Origin)
	if err != nil || r == nil {
		return false
	}
	const limit = 16 << 20
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	return r.Close() == nil && err == nil && len(raw) <= limit && site.VerifyOutage(raw, o)
}

// Each fresh management cluster must allocate its own identity and policy.
// The approved platform connection survives those cluster replacements.
type identities map[string]bool

func (used identities) fresh(identity, policy string) bool {
	if identity == "" || policy == "" || identity == policy || used[identity] || used[policy] {
		return false
	}
	used[identity], used[policy] = true, true
	return true
}

// Verify requires externally approved pins. No single row is released on error.
func Verify(raw []byte, approved string, open func(string) (io.ReadCloser, error),
	cloud, virt site.Input) ([2]Row, error) {
	var empty, rows [2]Row
	if open == nil || cloud.Candidate != approved || virt.Candidate != approved {
		return empty, u.ErrEvidence
	}
	idx, err := seal.Verify(raw, approved, open)
	if err != nil {
		return empty, err
	}
	results, err := site.ReplayPair(cloud, virt)
	if err != nil {
		return empty, err
	}
	used := identities{}
	for _, s := range idx.Sites {
		if !used.fresh(s.IdentityUID, s.PolicyUID) {
			return empty, u.ErrEvidence
		}
	}
	for j, r := range results {
		if len(r.Special.Bindings) != len(r.Report.Rounds) {
			return empty, u.ErrEvidence
		}
		for _, o := range r.Special.Interruptions {
			if !opener(open).confirms(o) {
				return empty, u.ErrEvidence
			}
		}
		for _, b := range r.Special.Bindings {
			// ReplayPair checks pre-enrollment failures against the original
			// blocked ledger row. There are no issued identities to reserve.
			if b.BeforeEnrollment == nil && !used.fresh(b.IdentityUID, b.PolicyUID) || !opener(open).matches(b.Origin) {
				return empty, u.ErrEvidence
			}
		}
		rows[j], err = summarize(idx, approved, open, r)
		if err != nil {
			return empty, err
		}
	}
	return rows, nil
}
