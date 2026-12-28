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

// Package cluster checks infrastructure prerequisites without creating any
// platform resources or contacting the workload API.
package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"k8s.io/apimachinery/pkg/types"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
)

// Binding is controller-owned metadata. A borrowed reservation is not a
// provider-created endpoint and never by itself supplies deletion authority.
type Binding struct {
	Key           network.Key            `json:"key"`
	Policy        infrav1.EndpointPolicy `json:"policy"`
	Endpoint      clusterv1.APIEndpoint  `json:"endpoint"`
	ReservationID string                 `json:"reservationID,omitempty"`
	ExternalID    string                 `json:"externalID,omitempty"`
}

func (b Binding) Encode() (string, error) {
	data, err := json.Marshal(b)
	return string(data), err
}

// ReadBinding rejects a malformed or foreign record instead of replacing it
// from a Secret, an observation in status, or the latest registration.
func ReadBinding(infra *infrav1.ZStackCluster, ownerUID types.UID) (Binding, bool, error) {
	raw, exists := infra.Annotations[infrav1.ClusterBindingAnnotation]
	if !exists {
		return Binding{}, false, nil
	}
	var b Binding
	if json.Unmarshal([]byte(raw), &b) != nil || !b.matches(infra, ownerUID) {
		return Binding{}, true, identity.ErrBindingImmutable
	}
	return b, true, nil
}

func (b Binding) matches(infra *infrav1.ZStackCluster, ownerUID types.UID) bool {
	scope := b.Key.Scope
	if ownerUID == "" || string(ownerUID) != b.Key.ClusterUID || scope.Namespace != infra.Namespace ||
		scope.Platform != c.Platform(infra.Spec.Platform) || scope.Project != infra.Spec.Project ||
		scope.ConnectionID == "" || b.Key.NetworkID != infra.Spec.NetworkID || b.Policy != infra.Spec.EndpointPolicy ||
		!b.Endpoint.IsValid() {
		return false
	}
	switch b.Policy {
	case infrav1.EndpointManaged:
		return b.ExternalID == "" && b.ReservationID != "" && infra.Spec.ControlPlaneEndpoint != nil && *infra.Spec.ControlPlaneEndpoint == b.Endpoint
	case infrav1.EndpointExternal:
		return b.ReservationID == "" && infra.Spec.ControlPlaneEndpoint == nil
	default:
		return false
	}
}

type Sessions interface {
	WithSession(context.Context, identity.Request, func(context.Context, c.Compute)) error
}

var _ Sessions = (*identity.Pool)(nil)

// Observer uses the same Authorize function as the pool. The first lookup
// pins the expected scope, the pool independently rechecks it at dispatch.
type Observer struct {
	// CheckCluster validates the live owner before opening a session and
	// binds all subsequent calls to the same administrator registration.
	CheckCluster func(context.Context, *clusterv1.Cluster, *infrav1.ZStackCluster) (context.Context, error)
	Authorize    identity.Authorize
	Sessions     Sessions
	// External verifies network reachability, certificate identity and the
	// administrator's explicit authorization for an existing endpoint.
	External func(context.Context, network.Key, clusterv1.APIEndpoint) (string, c.Decision)
}

type Observation struct {
	Binding *Binding
	Reason  string
	Recheck bool
}

const (
	conflict    = "BindingConflict"
	unavailable = "ConnectionUnavailable"
)

func (o Observer) Observe(ctx context.Context, owner *clusterv1.Cluster, infra *infrav1.ZStackCluster) Observation {
	endpoint := owner.Spec.ControlPlaneEndpoint
	if infra.Spec.EndpointPolicy == infrav1.EndpointExternal && !endpoint.IsValid() {
		return Observation{Reason: "WaitingForExternalEndpoint"}
	}
	prior, bound, err := ReadBinding(infra, owner.UID)
	if err != nil || (!bound && (infra.Spec.ControlPlaneEndpoint != nil || infra.Status.VerifiedScope != nil ||
		(infra.Status.Initialization.Provisioned != nil && *infra.Status.Initialization.Provisioned))) {
		return Observation{Reason: conflict}
	}
	if o.Authorize == nil || o.Sessions == nil {
		return Observation{Reason: "ConnectionNotConfigured"}
	}
	if o.CheckCluster != nil {
		ctx, err = o.CheckCluster(ctx, owner, infra)
		if err != nil || ctx == nil {
			return Observation{Reason: "AccessDenied", Recheck: true}
		}
	}
	req := identity.Request{Namespace: infra.Namespace, Platform: c.Platform(infra.Spec.Platform), Project: infra.Spec.Project,
		NetworkID: infra.Spec.NetworkID, ConnectionSecret: types.NamespacedName{Namespace: infra.Namespace, Name: infra.Spec.ConnectionSecret}}
	if bound {
		req.Bound = &prior.Key.Scope
	}
	reg, err := o.Authorize(ctx, req)
	if err != nil {
		return Observation{Reason: "AccessDenied"}
	}
	if bound && prior.Key.Scope != reg.Scope {
		return Observation{Reason: conflict}
	}
	req.Bound = &reg.Scope
	result := Observation{Reason: unavailable}
	key := network.Key{Scope: reg.Scope, ClusterUID: string(owner.UID), NetworkID: req.NetworkID}
	err = o.Sessions.WithSession(ctx, req, func(ctx context.Context, compute c.Compute) {
		result = o.check(ctx, compute, key, infra.Spec.EndpointPolicy, endpoint)
	})
	if err != nil {
		return sessionFailure(err)
	}
	if bound && result.Binding != nil && *result.Binding != prior {
		return Observation{Reason: conflict}
	}
	return result
}

func sessionFailure(err error) Observation {
	for _, safe := range []error{identity.ErrAccessDenied, identity.ErrBindingImmutable, identity.ErrTargetDenied, identity.ErrTLSUntrusted,
		identity.ErrVersionUnverified, identity.ErrSecretUnavailable, identity.ErrCredentialExpired, identity.ErrLoginFailed,
		identity.ErrProjectMismatch, identity.ErrPermissionDenied, identity.ErrPermissionUnknown, identity.ErrNetworkUnknown,
		identity.ErrNetworkUnsupported, identity.ErrBootstrapBlocked, identity.ErrRevocationPending, identity.ErrConnectionChanged, identity.ErrTimeout} {
		if errors.Is(err, safe) {
			return Observation{Reason: safe.Error(), Recheck: true}
		}
	}
	return Observation{Reason: unavailable, Recheck: true}
}

func (o Observer) check(ctx context.Context, compute c.Compute, key network.Key, policy infrav1.EndpointPolicy, endpoint clusterv1.APIEndpoint) Observation {
	b := Binding{Key: key, Policy: policy}
	switch policy {
	case infrav1.EndpointExternal:
		var decision c.Decision
		if o.External != nil {
			b.ExternalID, decision = o.External(ctx, key, endpoint)
		}
		if decision != c.Allowed || strings.TrimSpace(b.ExternalID) == "" {
			return Observation{Reason: "ExternalEndpointUnverified"}
		}
		b.Endpoint = endpoint
	case infrav1.EndpointManaged:
		checker, ok := compute.(network.Checker)
		if !ok {
			return Observation{Reason: "NetworkUnsupported"}
		}
		result := checker.Preflight(ctx, key)
		if !result.Ready() || !result.Endpoint.IsValid() || strings.TrimSpace(result.ReservationID) == "" {
			return Observation{Reason: "NetworkPreflightFailed", Recheck: result.Recheck}
		}
		if !endpoint.IsZero() && endpoint != result.Endpoint {
			return Observation{Reason: conflict}
		}
		b.Endpoint, b.ReservationID = result.Endpoint, result.ReservationID
	default:
		return Observation{Reason: "InvalidEndpointPolicy"}
	}
	return Observation{Binding: &b, Reason: "InfrastructureProvisioned"}
}
