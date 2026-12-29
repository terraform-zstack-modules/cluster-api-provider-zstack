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

package registration

import (
	"context"

	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
)

// AuthorizeWorkload requires the caller's existing scoped reconciliation.
// Do not mint a new claim from an endpoint or a kubeconfig Secret.
func (s Store) AuthorizeWorkload(ctx context.Context, owner *clusterv1.Cluster, infra *infrav1.ZStackCluster) error {
	g, err := s.current(ctx)
	if err != nil || owner == nil || infra == nil || g.ClusterUID != string(owner.UID) || !g.matches(owner, infra) ||
		infra.Annotations[infrav1.ClusterBindingAnnotation] == "" || owner.Spec.ControlPlaneEndpoint != g.endpoint() {
		return identity.ErrAccessDenied
	}
	return nil
}
