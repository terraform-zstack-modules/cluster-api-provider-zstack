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

package delivery

import (
	"context"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/workload"
)

// ManagedReport is for the management reconciliation loop only. Reuse the
// existing snapshot and ownership checks, but never open a direct session
// or authorize a caller-facing status/download operation.
func ManagedReport(ctx context.Context, store registration.Store, sessions cluster.Sessions, g ViewGrant) (cluster.WorkloadReport, error) {
	if store.Reader == nil || sessions == nil || g.ClusterUID == "" || g.InfrastructureUID == "" || g.Namespace == "" || g.Name == "" {
		return cluster.WorkloadReport{}, ErrObservation
	}
	r := observer{api: store.Reader, store: store, sessions: sessions, source: workload.Reader{Management: store.Reader, Authorize: store.AuthorizeWorkload}}
	s, err := r.observe(ctx, g)
	if err != nil || s.ClusterUID != g.ClusterUID || s.Report.ClusterUID != g.ClusterUID || len(s.Blockers) > 0 {
		return cluster.WorkloadReport{}, ErrObservation
	}
	return s.Report, nil
}
