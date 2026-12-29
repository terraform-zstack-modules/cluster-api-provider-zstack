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
	"net/http"
	"slices"
	"strings"
	"time"

	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/zstack"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/zsvirt"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
	vmservice "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

// Store has no default tenant or backend. FirstCreate reads only Kubernetes
// records. It must never borrow the session from which it was invoked.
type Store struct {
	// CurrentPublication checks the exact live publication before a managed
	// create, even if the projected Secret volume is one revision behind.
	CurrentPublication func(context.Context, string, string) bool
	Path               string
	CleanupDir         string
	Reader             client.Reader
	FirstCreate        func(context.Context, client.Reader, network.Key, string) (c.Operation, error)
}

type claimKey struct{}

type machineKey struct{}

type machineClaim struct {
	Target identity.BindingTarget
	Cancel bool
}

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
	policy := g.Policy
	if g.legacy() {
		policy = infrav1.EndpointManaged
	}
	if !g.legacy() && (owner.Spec.ControlPlaneEndpoint != g.endpoint() || infra.Status.OwnedEndpointID != "" || infra.Spec.ControlPlaneEndpoint != nil) {
		return false
	}
	if g.Namespace != owner.Namespace || g.Namespace != infra.Namespace || g.ClusterName != owner.Name || g.InfrastructureUID != string(infra.UID) ||
		owner.Spec.InfrastructureRef.Name != infra.Name || spec.EndpointPolicy != policy || c.Platform(spec.Platform) != g.scope().Platform ||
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
	if err != nil || b.Key != g.key() || b.Endpoint != g.endpoint() {
		return false
	}
	if g.legacy() {
		return b.ReservationID == g.Reservation.ID
	}
	return b.ExternalID == g.pin()
}

// CheckCluster runs after CAPI ownership resolution, before reading Secrets.
func (s Store) CheckCluster(ctx context.Context, owner *clusterv1.Cluster, infra *infrav1.ZStackCluster) (context.Context, error) {
	if owner == nil || infra == nil {
		return nil, identity.ErrAccessDenied
	}
	g, err := s.read(string(owner.UID))
	if err != nil || ctx.Err() != nil || !g.matches(owner, infra) {
		return nil, identity.ErrAccessDenied
	}
	return context.WithValue(ctx, claimKey{}, g), nil
}

// CheckMachine also binds each role to the exact registered release and
// offering. Reconcile supplies a freshly checked CAPI ownership chain.
func (s Store) CheckMachine(ctx context.Context, owner *clusterv1.Cluster, infra *infrav1.ZStackCluster, m *clusterv1.Machine, vm *infrav1.ZStackMachine) (context.Context, error) {
	if m == nil || vm == nil {
		return nil, identity.ErrAccessDenied
	}
	ctx, err := s.CheckCluster(ctx, owner, infra)
	if err != nil {
		return nil, err
	}
	g := ctx.Value(claimKey{}).(grant)
	selected := g.Worker
	if _, cp := m.Labels[clusterv1.MachineControlPlaneLabel]; cp {
		selected = g.ControlPlane
	}
	expected := infrav1.MachineParameters{ImageID: g.ImageID, NetworkID: g.NetworkID, OfferingID: selected.OfferingID, RootDiskGiB: selected.RootDiskGiB, CPU: selected.CPU, MemoryBytes: selected.MemoryBytes}
	if m.Namespace != g.Namespace || vm.Namespace != g.Namespace || m.Spec.ClusterName != g.ClusterName || m.Spec.InfrastructureRef.Name != vm.Name ||
		m.Spec.Version != g.Evidence.Kubernetes || vm.Spec.MachineParameters != expected {
		return nil, identity.ErrAccessDenied
	}
	target := identity.BindingTarget{Key: client.ObjectKeyFromObject(vm), InfrastructureUID: vm.UID, MachineUID: m.UID, ClusterUID: owner.UID, Scope: g.scope()}
	ctx = context.WithValue(ctx, machineKey{}, machineClaim{Target: target, Cancel: vm.DeletionTimestamp != nil && m.DeletionTimestamp != nil})
	return ctx, nil
}

func (s Store) Authorize(ctx context.Context, req identity.Request) (identity.Registration, error) {
	g, err := s.current(ctx)
	if err != nil || req.Platform != g.scope().Platform || req.Namespace != g.Namespace || req.Project != g.Project || req.NetworkID != g.NetworkID ||
		req.ConnectionSecret.Namespace != g.Namespace || req.ConnectionSecret.Name != g.Credential || (req.Bound != nil && *req.Bound != g.scope()) {
		return identity.Registration{}, identity.ErrAccessDenied
	}
	reg := identity.Registration{Scope: g.scope(), Tenant: g.Tenant, Endpoint: g.Endpoint, AllowInsecureHTTP: g.AllowInsecureHTTP, Credential: req.ConnectionSecret, VersionVerified: true}
	if !g.AllowInsecureHTTP {
		reg.CA = client.ObjectKey{Namespace: g.Namespace, Name: g.CA}
	}
	return reg, nil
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
	if err != nil || scope.Platform != c.Cloud || g.scope() != scope || g.AccountUUID != account || g.NetworkID != id {
		return zstack.Profile{}
	}
	return zstack.Profile{Scope: scope, AccountUUID: account, NetworkID: id, APIs: g.apis(), PrincipalUUID: g.Evidence.Native.UserUUID,
		MaxBootstrapBytes: g.Evidence.MaxBootstrapBytes, ProtectedBindings: g.Evidence.ProtectedBindings}
}

// Resolve may return an empty FirstCreate while CAPI is still waiting for
// infrastructure readiness. Cloud requires the protected operation for writes.
func (s Store) Resolve(ctx context.Context, key network.Key) (network.Reservation, c.Reason) {
	g, err := s.current(ctx)
	if err != nil || !g.legacy() || g.key() != key || s.FirstCreate == nil || s.Reader == nil {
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
	return identity.NewCheckedPool(s.Reader, s.directLogin, s.open, 30*time.Second, s.preflight)
}

// Automatic publications refer to a site credential. Never resolve a
// same-named tenant Secret in the direct SDK path. BindingStore still uses
// Authorize to compare metadata without reading login material.
func (s Store) directLogin(ctx context.Context, req identity.Request) (identity.Registration, error) {
	g, err := s.current(ctx)
	if err != nil || g.Evidence.LogScope == CAPZLogs {
		return identity.Registration{}, identity.ErrAccessDenied
	}
	return s.Authorize(ctx, req)
}

func (s Store) open(ctx context.Context, reg identity.Registration, hc *http.Client, cred identity.Credentials) (identity.Session, error) {
	g, err := s.current(ctx)
	if err != nil || g.scope() != reg.Scope {
		return nil, identity.ErrAccessDenied
	}
	var open identity.Open
	switch {
	case g.legacy():
		open = zstack.NewNetworkOpen(s.cloudProfile(true), zstack.Retirement{Claim: vmservice.ClaimRetirement}, s.Resolve)
	case g.Platform == c.Cloud:
		open = zstack.NewLifecycleOpen(s.cloudProfile(false), zstack.Retirement{Claim: vmservice.ClaimRetirement})
	case g.Platform == c.ZSvirt:
		open = zsvirt.NewAccountLifecycleOpen(s.virtProfile, zsvirt.Retirement{Claim: vmservice.ClaimRetirement})
	default:
		return nil, identity.ErrAccessDenied
	}
	return open(ctx, reg, hc, cred)
}

// AuthorizeRetirement is a separate Q6 decision, never inferred from a
// successful permission query or the normal provisioning grant.
func (s Store) AuthorizeRetirement(ctx context.Context, b c.Binding) c.Decision {
	g, err := s.current(ctx)
	m, ok := ctx.Value(machineKey{}).(machineClaim)
	if err != nil || !ok || !g.Retirement.allowed() || g.scope() != b.Scope || g.ClusterUID != b.ClusterUID || string(m.Target.MachineUID) != b.MachineUID || b.MachineUID == "" || !uuid.MatchString(b.VMUUID) {
		return c.Denied
	}
	return c.Allowed
}

// AuthorizeCreate is deliberately separate from read, evidence collection and
// retirement. Failed or expired logging audits must stop new sensitive delivery
// while preserving recovery and revocation of previously submitted operations.
func (s Store) AuthorizeCreate(ctx context.Context, b c.Binding) c.Decision {
	g, err := s.current(ctx)
	m, ok := ctx.Value(machineKey{}).(machineClaim)
	if err != nil || !ok || m.Cancel || g.scope() != b.Scope || g.ClusterUID != b.ClusterUID ||
		b.MachineUID == "" || string(m.Target.MachineUID) != b.MachineUID || !uuid.MatchString(b.VMUUID) {
		return c.Denied
	}
	if g.Evidence.LogScope == CAPZLogs && (s.CurrentPublication == nil || !s.CurrentPublication(ctx, g.Evidence.RequestUID, stamp(g))) {
		return c.Denied
	}
	if g.legacy() || g.logsVerified(time.Now()) {
		return c.Allowed
	}
	return c.Denied
}

func (g grant) logsVerified(now time.Time) bool {
	e := g.Evidence
	log := e.LogIsolation
	for _, v := range []string{e.LogIsolationDigest, e.ConfigurationDigest, e.PlatformImageDigest, e.ImageDigest} {
		if !digest.MatchString(v) || v == "sha256:"+strings.Repeat("0", 64) {
			return false
		}
	}
	return log.NoSensitiveOutput && !log.ScannedAt.IsZero() && !log.ScannedAt.After(now) && now.Before(log.ValidUntil) &&
		log.Platform == g.Platform && log.ConnectionID == g.ConnectionID && log.Project == g.Project && log.Account == g.AccountUUID &&
		log.NetworkID == g.NetworkID && log.Server == e.Server && log.SDK == e.SDK && log.Access == e.Access &&
		log.ImageID == g.ImageID && log.ImageDigest == e.ImageDigest && log.PlatformImageDigest == e.PlatformImageDigest &&
		log.ConfigurationDigest == e.ConfigurationDigest
}
