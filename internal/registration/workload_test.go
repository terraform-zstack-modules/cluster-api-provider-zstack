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
	"testing"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
)

func TestWorkloadAuthorization(t *testing.T) {
	f := newFixture(t)
	f.write(t)
	bound := cluster.Binding{Key: f.g.key(), Policy: infrav1.EndpointManaged, Endpoint: f.g.endpoint(), ReservationID: f.g.Reservation.ID}
	raw, err := bound.Encode()
	if err != nil {
		t.Fatal(err)
	}
	f.infra.Annotations = map[string]string{infrav1.ClusterBindingAnnotation: raw}
	f.infra.Spec.ControlPlaneEndpoint = &bound.Endpoint
	f.owner.Spec.ControlPlaneEndpoint = bound.Endpoint
	ctx, err := f.check(t.Context())
	if err != nil || f.AuthorizeWorkload(ctx, &f.owner, &f.infra) != nil {
		t.Fatal("expected registered endpoint")
	}
	if f.AuthorizeWorkload(t.Context(), &f.owner, &f.infra) != identity.ErrAccessDenied {
		t.Fatal("unscoped context")
	}
	other := f.owner.DeepCopy()
	other.Spec.ControlPlaneEndpoint.Host = "192.0.2.25"
	if f.AuthorizeWorkload(ctx, other, &f.infra) != identity.ErrAccessDenied {
		t.Fatal("foreign endpoint")
	}
	f.g.ClusterUID = "recreated"
	f.write(t)
	if f.AuthorizeWorkload(ctx, &f.owner, &f.infra) != identity.ErrAccessDenied {
		t.Fatal("recreated owner")
	}
}
