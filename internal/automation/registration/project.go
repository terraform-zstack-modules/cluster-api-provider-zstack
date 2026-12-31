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
	"crypto/sha256"
	"encoding/json"
	"fmt"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
)

func shape(p delivery.Pool) reg.ProjectionShape {
	return reg.ProjectionShape{CPU: p.CPU, MemoryBytes: p.MemoryBytes, OfferingID: p.Offering, RootDiskGiB: int64(p.RootDiskGiB)}
}

func project(p *approval.Plan, l lease.Lease, auth Permit) reg.Projection {
	r, a := p.Request, p.Approvals
	g := reg.Projection{Platform: l.Platform, Policy: infra.EndpointExternal, Tenant: l.AccountUUID,
		Namespace: l.Namespace, ClusterName: l.Name, ClusterUID: string(l.ClusterUID), InfrastructureUID: string(l.InfrastructureUID),
		ConnectionID: l.ConnectionID, Project: l.Project, AccountUUID: l.AccountUUID, Endpoint: l.Endpoint, Credential: l.ConnectionSecret,
		CA: p.Grant.Identity.CA.Name, AllowInsecureHTTP: p.Grant.Identity.AllowInsecureHTTP, NetworkID: l.NetworkID, ImageID: a.ImageID,
		ControlPlane: shape(r.ControlPlane), Worker: shape(r.Workers), ValidUntil: p.PublicationUntil}
	if auth.ValidUntil.Before(g.ValidUntil) {
		g.ValidUntil = auth.ValidUntil
	}
	f := &g.Frontend
	// Pin the authorization version even when a rotated Secret keeps its
	// name and expiration. A stale withdrawal must not remove its successor.
	version, _ := json.Marshal([]any{auth.ApprovalID, auth.Binding})
	f.Grant = fmt.Sprintf("%x", sha256.Sum256(version))
	f.ID, f.Listener, f.Owner, f.Revision = l.FrontendID, l.ListenerID, l.Owner, l.ReservationRevision
	f.Reserved, f.IPSAN, f.PassThrough = a.Endpoint.Reserved, l.Host, a.Endpoint.PassThrough
	f.ExternalManagement, f.NodeReturnRoute, f.HealthRoute = true, a.Endpoint.RouteVerified, a.Endpoint.RouteVerified
	b := &g.Reservation
	b.ID, b.Host, b.ManagementCIDR, b.NodeCIDR, b.PodCIDR, b.ServiceCIDR = l.ReservationID, l.Host, a.Network.ManagementCIDR, r.Network.NodeCIDR, r.Network.PodCIDR, r.Network.ServiceCIDR
	b.Exclusive, b.RouteVerified, b.SANVerified = a.Endpoint.Exclusive, a.Endpoint.RouteVerified, a.Endpoint.SANVerified
	e := &g.Evidence
	e.Access, e.CleanupMethod = p.Report.Access, "StopStart"
	e.LogScope, e.RequestUID = reg.CAPZLogs, string(p.Target.UID)
	e.LogIsolation, e.LogIsolationDigest = reg.LogProof(p.Report), p.LogDigest
	e.ConfigurationDigest, e.PlatformImageDigest = p.Report.ConfigurationDigest, p.Report.PlatformImageDigest
	e.Server, e.SDK, e.Kubernetes, e.Architecture = l.ServerVersion, p.Report.SDK, r.KubernetesVersion, a.Artifact.BuildInput.Architecture
	e.NodeRelease, e.ImageDigest, e.RoleReportDigest = r.NodeRelease, p.Report.ImageDigest, a.Catalog.Approval.RoleReportDigest
	e.ImportVerified, e.ProfileVerified = a.ConnectionVerified, a.ConnectionVerified
	e.ProtectedBindings, e.MetadataIsolated, e.DeliveryVerified = auth.ProtectedBindings, auth.MetadataIsolated, auth.DeliveryVerified
	e.MaxBootstrapBytes = auth.MaxBootstrapBytes
	g.Retirement.Mode = p.Grant.Policy.Retirement
	g.Retirement.DedicatedRoot, g.Retirement.RetentionVerified, g.Retirement.NoManagedBackends = auth.DedicatedRoot, auth.RetentionVerified, auth.NoManagedBackends
	return g
}
