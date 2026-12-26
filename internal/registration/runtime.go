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
	"slices"
	"time"

	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/zstack"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
	vmservice "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

// Store has no default tenant or backend. FirstCreate reads only Kubernetes
// records. It must never borrow the session from which it was invoked.
type Store struct {
	Path        string
	Reader      client.Reader
	FirstCreate func(context.Context, client.Reader, network.Key, string) (c.Operation, error)
}

type claimKey struct{}
type machineKey struct{}

func (s Store) current(ctx context.Context) (grant, error) {
	old, ok := ctx.Value(claimKey{}).(grant)
	if !ok || ctx.Err() != nil {
		return grant{}, identity.ErrAccessDenied
	}
	live, err := s.read(old.ClusterUID)
	if err != nil || live != old {
		return grant{}, identity.ErrAccessDenied
	}
	return live, nil
}

func (g grant) key() network.Key {
	return network.Key{Scope: g.scope(), NetworkID: g.NetworkID, ClusterUID: g.ClusterUID}
}

func (g grant) endpoint() clusterv1.APIEndpoint {
	return clusterv1.APIEndpoint{Host: g.Reservation.Host, Port: 6443}
}

func (g grant) matches(owner *clusterv1.Cluster, infra *infrav1.ZStackCluster) bool {
	spec := infra.Spec
	if g.Namespace != owner.Namespace || g.Namespace != infra.Namespace || g.ClusterName != owner.Name || g.InfrastructureUID != string(infra.UID) ||
		owner.Spec.InfrastructureRef.Name != infra.Name || spec.EndpointPolicy != infrav1.EndpointManaged || spec.Platform != infrav1.PlatformCloud ||
		g.Project != spec.Project || g.NetworkID != spec.NetworkID || g.Credential != spec.ConnectionSecret {
		return false
	}
	n := owner.Spec.ClusterNetwork
	if !slices.Equal(n.Pods.CIDRBlocks, []string{g.Reservation.PodCIDR}) || !slices.Equal(n.Services.CIDRBlocks, []string{g.Reservation.ServiceCIDR}) ||
		(n.APIServerPort != 0 && n.APIServerPort != 6443) || (owner.Spec.Topology.Version != "" && owner.Spec.Topology.Version != g.Evidence.Kubernetes) {
		return false
	}
	if ep := owner.Spec.ControlPlaneEndpoint; !ep.IsZero() && ep != g.endpoint() {
		return false
	}
	b, found, err := cluster.ReadBinding(infra, owner.UID)
	if !found {
		return err == nil && spec.ControlPlaneEndpoint == nil
	}
	return err == nil && b.Key == g.key() && b.ReservationID == g.Reservation.ID && b.Endpoint == g.endpoint()
}

// CheckCluster runs after CAPI ownership resolution, before reading Secrets.
func (s Store) CheckCluster(ctx context.Context, owner *clusterv1.Cluster, infra *infrav1.ZStackCluster) (context.Context, error) {
	g, err := s.read(string(owner.UID))
	if err != nil || ctx.Err() != nil || !g.matches(owner, infra) {
		return nil, identity.ErrAccessDenied
	}
	return context.WithValue(ctx, claimKey{}, g), nil
}

// CheckMachine also binds each role to the exact registered release and
// offering. Reconcile supplies a freshly checked CAPI ownership chain.
func (s Store) CheckMachine(ctx context.Context, owner *clusterv1.Cluster, infra *infrav1.ZStackCluster, m *clusterv1.Machine, vm *infrav1.ZStackMachine) (context.Context, error) {
	ctx, err := s.CheckCluster(ctx, owner, infra)
	if err != nil {
		return nil, err
	}
	g := ctx.Value(claimKey{}).(grant)
	selected := g.Worker
	if _, cp := m.Labels[clusterv1.MachineControlPlaneLabel]; cp {
		selected = g.ControlPlane
	}
	expected := infrav1.MachineParameters{ImageID: g.ImageID, NetworkID: g.NetworkID, OfferingID: selected.OfferingID, RootDiskGiB: selected.RootDiskGiB}
	if m.Namespace != g.Namespace || vm.Namespace != g.Namespace || m.Spec.ClusterName != g.ClusterName || m.Spec.InfrastructureRef.Name != vm.Name ||
		m.Spec.Version != g.Evidence.Kubernetes || vm.Spec.MachineParameters != expected {
		return nil, identity.ErrAccessDenied
	}
	return context.WithValue(ctx, machineKey{}, string(m.UID)), nil
}

func (s Store) Authorize(ctx context.Context, req identity.Request) (identity.Registration, error) {
	g, err := s.current(ctx)
	if err != nil || req.Platform != c.Cloud || req.Namespace != g.Namespace || req.Project != g.Project || req.NetworkID != g.NetworkID ||
		req.ConnectionSecret.Namespace != g.Namespace || req.ConnectionSecret.Name != g.Credential || (req.Bound != nil && *req.Bound != g.scope()) {
		return identity.Registration{}, identity.ErrAccessDenied
	}
	return identity.Registration{Scope: g.scope(), Tenant: g.Tenant, Endpoint: g.Endpoint, Credential: req.ConnectionSecret,
		CA: client.ObjectKey{Namespace: g.Namespace, Name: g.CA}, VersionVerified: true}, nil
}

// APICheckApiPermissionMsg resolves class names, not SDK action names.
// This list is a request for live checks, never a grant by itself.
func requiredAPIs() map[c.Permission][]string {
	const header = "org.zstack.header."
	const l3 = header + "network.l3."
	const create = header + "vm.APICreateVmInstanceMsg"
	return map[c.Permission][]string{
		c.ScopeRead:        {header + "identity.APICheckApiPermissionMsg"},
		c.CatalogUse:       {header + "image.APIQueryImageMsg", header + "configuration.APIQueryInstanceOfferingMsg", l3 + "APIQueryL3NetworkMsg", l3 + "APIQueryIpRangeMsg", l3 + "APICheckIpAvailabilityMsg"},
		c.BootstrapDeliver: {create}, c.VMCreate: {create},
		c.OperationRead: {header + "vm.APIQueryVmInstanceMsg", header + "identity.APIQueryAccountResourceRefMsg", header + "tag.APIQueryUserTagMsg"},
		c.VMRetire:      {header + "vm.APIDestroyVmInstanceMsg"},
	}
}

func (s Store) profile(ctx context.Context, scope c.Scope, account, id string) zstack.Profile {
	g, err := s.current(ctx)
	if err != nil || g.scope() != scope || g.AccountUUID != account || g.NetworkID != id {
		return zstack.Profile{}
	}
	return zstack.Profile{Scope: scope, AccountUUID: account, NetworkID: id, APIs: requiredAPIs(),
		MaxBootstrapBytes: g.Evidence.MaxBootstrapBytes, ProtectedBindings: g.Evidence.ProtectedBindings}
}

// Resolve may return an empty FirstCreate while CAPI is still waiting for
// infrastructure readiness. Cloud requires the protected operation for writes.
func (s Store) Resolve(ctx context.Context, key network.Key) (network.Reservation, c.Reason) {
	g, err := s.current(ctx)
	if err != nil || g.key() != key || s.FirstCreate == nil || s.Reader == nil {
		return network.Reservation{}, c.PermissionDenied
	}
	r := g.Reservation
	op, err := s.FirstCreate(ctx, s.Reader, key, r.Host)
	if err != nil || (op != (c.Operation{}) && (op.Check(key.Scope, c.Create) != c.NoFailure || op.Binding.ClusterUID != key.ClusterUID || !uuid.MatchString(op.Binding.VMUUID))) {
		return network.Reservation{}, c.Conflict
	}
	if _, err = s.current(ctx); err != nil {
		return network.Reservation{}, c.PermissionDenied
	}
	return network.Reservation{Key: key, ID: r.ID, Endpoint: g.endpoint(), ManagementCIDR: r.ManagementCIDR, NodeCIDR: r.NodeCIDR,
		PodCIDR: r.PodCIDR, ServiceCIDR: r.ServiceCIDR, Exclusive: r.Exclusive, RouteVerified: r.RouteVerified, SANVerified: r.SANVerified,
		StaticIPAllowed: r.StaticIPAllowed, ValidUntil: g.ValidUntil, FirstCreate: op}, c.NoFailure
}

func (s Store) Sessions() (*identity.Pool, error) {
	return identity.NewPool(s.Reader, s.Authorize, zstack.NewNetworkOpen(s.profile, zstack.Retirement{Claim: vmservice.ClaimRetirement}, s.Resolve), 30*time.Second)
}

// AuthorizeRetirement is a separate Q6 decision, never inferred from a
// successful permission query or the normal provisioning grant.
func (s Store) AuthorizeRetirement(ctx context.Context, b c.Binding) c.Decision {
	g, err := s.current(ctx)
	if err != nil || !g.Retirement.allowed() || g.scope() != b.Scope || g.ClusterUID != b.ClusterUID || ctx.Value(machineKey{}) != b.MachineUID || b.MachineUID == "" || !uuid.MatchString(b.VMUUID) {
		return c.Denied
	}
	return c.Allowed
}
