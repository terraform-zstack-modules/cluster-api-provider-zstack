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

package orchestrator

import (
	"context"
	"testing"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/readiness"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
)

func TestDeliveryDecision(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		single, ready, clean bool
		reason               string
		err                  error
		want                 Stage
	}{
		{"ready", false, true, true, cluster.ProbePassed, nil, Delivered},
		{"pending cleanup", false, true, false, cluster.ProbePassed, nil, VerifyingCleanup},
		{"unknown", false, true, true, cluster.ProbePassed, readiness.ErrPending, Probing},
		{"stale probe", false, false, true, cluster.ProbePassed, nil, Probing},
		{"single worker", true, false, true, cluster.ProbeDegraded, nil, Delivered},
		{"single cleanup pending", true, false, false, cluster.ProbeDegraded, nil, VerifyingCleanup},
		{"prior size", true, true, true, cluster.ProbePassed, nil, Probing},
		{"prior degraded", false, false, true, cluster.ProbeDegraded, nil, Probing},
		{"unexpected probe", false, true, true, cluster.ProbeDegraded, nil, Probing},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := readiness.State{Reason: tc.reason, BusinessReady: tc.ready, CleanupConfirmed: tc.clean}
			if got := decision(tc.single, s, tc.err); got != tc.want {
				t.Fatalf("decision=%d want %d", got, tc.want)
			}
		})
	}
}

type staleSite struct {
	Site
	revoked bool
}

func (s *staleSite) Workload(context.Context, Binding) (Workload, error) {
	s.revoked = true
	var w Workload
	w.Authority.CA = []byte("test-root")
	w.pinCA(w.Authority.CA)
	return w, nil
}
func TestRecheckBeforeNetwork(t *testing.T) {
	s := &staleSite{}
	checked := false
	_, err := (Engine{Site: s}).converge(t.Context(), Binding{Plan: &approval.Plan{}}, Progress{}, func() bool { checked = s.revoked; return !s.revoked })
	if err != errChanged || !checked {
		t.Fatal("workload discovery did not fence changed request")
	}
}
