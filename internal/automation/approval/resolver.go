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

// Package approval verifies site records and live catalog visibility before
// reserving node capacity. It never creates or mutates platform resources.
package approval

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	strict "sigs.k8s.io/json"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/zstack"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/zsvirt"
	d "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/templates/addons/cni"
)

var (
	ErrCatalog  = errors.New("PlatformCatalogUnavailable")
	ErrEvidence = errors.New("UnverifiedSiteEvidence")
	ErrExpired  = errors.New("ApprovalExpired")
	ErrEndpoint = errors.New("EndpointNotApproved")
	digest      = regexp.MustCompile("^sha256:[a-f0-9]{64}$")
)

// Resolver uses an uncached reader, including during conflict retries.
type Resolver struct {
	// Catalog is required for the automated Gateway route. An error is final.
	Catalog         func(context.Context, Target, cloud.CatalogQuery) error
	Reader          client.Reader
	Writer          client.Writer
	SystemNamespace string
}

type Target struct {
	Key client.ObjectKey
	UID types.UID
}

// Profile is read only from capz-profile-<policy UID> in the management
// namespace. It pins one site combination, not a per-cluster approval.
type Profile struct {
	PolicyGeneration    int64             `json:"policyGeneration"`
	UserUUID            string            `json:"userUUID"`
	TemplateDigest      string            `json:"templateDigest"`
	LogDigest           string            `json:"logDigest"`
	ConfigurationDigest string            `json:"configurationDigest"`
	PlatformImageDigest string            `json:"platformImageDigest"`
	ValidUntil          time.Time         `json:"validUntil"`
	ControlPlane        d.Shape           `json:"controlPlane"`
	Workers             d.Shape           `json:"workers"`
	NodeCIDR            string            `json:"nodeCIDR"`
	PodCIDR             string            `json:"podCIDR"`
	ServiceCIDR         string            `json:"serviceCIDR"`
	Network             d.NetworkApproval `json:"network"`
	Artifact            d.Artifact        `json:"artifact"`
	Catalog             d.Catalog         `json:"catalog"`
	Inventory           cni.Inventory     `json:"inventory"`
}

type LogReport struct {
	Platform            c.Platform `json:"platform"`
	ConnectionID        string     `json:"connectionID"`
	Project             string     `json:"project"`
	Account             string     `json:"accountUUID"`
	NetworkID           string     `json:"networkID"`
	Server              string     `json:"serverVersion"`
	SDK                 string     `json:"sdkVersion"`
	Access              string     `json:"access"`
	ImageID             string     `json:"imageID"`
	ImageDigest         string     `json:"imageDigest"`
	PlatformImageDigest string     `json:"platformImageDigest"`
	ConfigurationDigest string     `json:"configurationDigest"`
	ScannedAt           time.Time  `json:"scannedAt"`
	ValidUntil          time.Time  `json:"validUntil"`
	NoSensitiveOutput   bool       `json:"noSensitiveOutput"`
}

// Plan is an internal observation. Never copy the full plan into status.
type Plan struct {
	Target     Target
	Generation int64
	Request    d.Request
	Approvals  d.Approvals
	Grant      webhook.SiteGrant
	Report     LogReport
	LogDigest  string
	// PublicationUntil is the fixed upper bound of the independently
	// approved evidence. It never authorizes an online operation.
	PublicationUntil time.Time
	profileVersion   string
}

func validDigest(value string) bool {
	return digest.MatchString(value) && value != "sha256:"+strings.Repeat("0", 64)
}

func decode(raw string, out any) bool {
	unknown, err := strict.UnmarshalStrict([]byte(raw), out)
	return err == nil && len(unknown) == 0
}

func (p *Plan) profile(ctx context.Context, r *Resolver) (Profile, error) {
	g := p.Grant
	var cm corev1.ConfigMap
	key := client.ObjectKey{Namespace: r.SystemNamespace, Name: "capz-profile-" + g.Binding.PolicyUID}
	if r.Reader.Get(ctx, key, &cm) != nil || cm.DeletionTimestamp != nil || cm.ResourceVersion == "" {
		return Profile{}, ErrEvidence
	}
	p.profileVersion = cm.ResourceVersion
	var f Profile
	raw := cm.Data["log.json"]
	if !decode(cm.Data["profile.json"], &f) || !decode(raw, &p.Report) || f.LogDigest != fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(raw))) ||
		f.PolicyGeneration != g.Binding.PolicyGeneration || !validDigest(f.ConfigurationDigest) || !validDigest(f.PlatformImageDigest) || !validDigest(f.TemplateDigest) {
		return Profile{}, ErrEvidence
	}
	l := p.Report
	now := time.Now()
	if !now.Before(f.ValidUntil) || !now.Before(l.ValidUntil) {
		return Profile{}, ErrExpired
	}
	sdk := "v0.0.10"
	if g.Identity.Platform == "zsvirt" {
		sdk = "v1.2.0"
	}
	if !l.NoSensitiveOutput || l.ScannedAt.IsZero() || l.ScannedAt.After(now) ||
		l.Platform != c.Platform(g.Identity.Platform) || l.Project != g.Policy.Project || l.Account != g.Policy.AccountUUID ||
		l.ConnectionID != g.Binding.ConnectionID || l.Server != g.Identity.ServerVersion || l.SDK != sdk || l.Access != "Gateway" ||
		l.NetworkID != g.Policy.NetworkID || l.ImageID != g.Policy.ImageID || !validDigest(l.ImageDigest) || l.ImageDigest != f.Artifact.BuildOutput.FileDigest ||
		l.PlatformImageDigest != f.PlatformImageDigest || l.ConfigurationDigest != f.ConfigurationDigest {
		return Profile{}, ErrEvidence
	}
	p.LogDigest = f.LogDigest
	return f, nil
}

func (r *Resolver) site() webhook.SiteReader {
	return webhook.SiteReader{API: r.Reader, SystemNamespace: r.SystemNamespace}
}

func (r *Resolver) current(ctx context.Context, p *Plan) error {
	obj, err := r.live(ctx, p.Target, false)
	if err != nil || obj.Generation != p.Generation {
		return ErrChanged
	}
	var meta corev1.ConfigMap
	if r.Reader.Get(ctx, client.ObjectKey{Namespace: r.SystemNamespace, Name: "capz-profile-" + p.Grant.Binding.PolicyUID}, &meta) != nil ||
		meta.DeletionTimestamp != nil || meta.ResourceVersion != p.profileVersion {
		return ErrChanged
	}
	if r.site().Revalidate(ctx, obj.Namespace, obj.Spec.IdentityRef, obj.Spec.PolicyRef, time.Now(), p.Grant.Binding) != nil {
		return ErrChanged
	}
	if !time.Now().Before(p.Approvals.ValidUntil) {
		return ErrExpired
	}
	return nil
}

func (p *Plan) online(ctx context.Context, r *Resolver, f Profile) error {
	g := p.Grant
	i := g.Identity
	q := cloud.CatalogQuery{
		Scope:       c.Scope{Platform: c.Platform(i.Platform), Namespace: p.Request.Namespace, ConnectionID: g.Binding.ConnectionID, Project: g.Policy.Project},
		AccountUUID: g.Policy.AccountUUID, UserUUID: f.UserUUID, ServerVersion: i.ServerVersion,
		ImageID: g.Policy.ImageID, NetworkID: g.Policy.NetworkID, Architecture: f.Artifact.BuildInput.Architecture, VirtualBytes: f.Artifact.BuildOutput.VirtualBytes,
		Offerings: []string{f.ControlPlane.Offering, f.Workers.Offering}, Ranges: f.Network.Ranges,
	}
	if r.Catalog != nil {
		if err := r.Catalog(ctx, p.Target, q); err != nil {
			return ErrCatalog
		}
		return nil
	}
	open := zstack.OpenCatalog()
	if q.Scope.Platform == c.ZSvirt {
		open = zsvirt.OpenCatalog()
	}
	access := identity.CatalogAccess{Registration: identity.Registration{Tenant: p.Request.Namespace, Scope: q.Scope, Endpoint: i.Endpoint, AllowInsecureHTTP: i.AllowInsecureHTTP,
		Credential: client.ObjectKey{Namespace: r.SystemNamespace, Name: i.Credential.Name}, VersionVerified: true},
		CredentialUID: types.UID(i.Credential.UID), CAUID: types.UID(i.CA.UID), CredentialVersion: g.Binding.CredentialResourceVersion, CAVersion: i.CAResourceVersion}
	if !i.AllowInsecureHTTP {
		access.Registration.CA = client.ObjectKey{Namespace: r.SystemNamespace, Name: i.CA.Name}
	}
	if err := access.Verify(ctx, r.Reader, open, q); err != nil {
		if errors.Is(err, identity.ErrRevocationPending) {
			return err
		}
		return ErrCatalog
	}
	return nil
}

func pool(shape d.Shape, replicas int32) d.Pool {
	return d.Pool{CPU: shape.CPU, MemoryBytes: shape.MemoryBytes, Offering: shape.Offering, RootDiskGiB: shape.RootDiskGiB, Replicas: replicas}
}

// Prepare checks current evidence and reserves capacity before E18 allocates an
// address. A reservation is not permission to submit.
func (r *Resolver) Prepare(ctx context.Context, ref Target) (*Plan, error) {
	obj, err := r.live(ctx, ref, false)
	if err != nil {
		return nil, err
	}
	owner, err := webhook.ReadRequestOwner(obj)
	if err != nil {
		return nil, ErrChanged
	}
	s := obj.Spec
	g, err := r.site().Resolve(ctx, obj.Namespace, s.IdentityRef, s.PolicyRef, time.Now())
	if err != nil || owner.ConnectionID != g.Binding.ConnectionID || owner.PolicyUID != g.Binding.PolicyUID ||
		s.KubernetesVersion != g.Policy.KubernetesVersion {
		return nil, ErrChanged
	}
	p := &Plan{Target: ref, Generation: obj.Generation, Grant: g}
	f, err := p.profile(ctx, r)
	if err != nil {
		return nil, err
	}
	until := g.Policy.ValidUntil.Time
	for _, expiry := range []time.Time{f.ValidUntil, p.Report.ValidUntil} {
		if expiry.Before(until) {
			until = expiry
		}
	}
	p.PublicationUntil = until
	// Online preflight remains deliberately short. Its sliding deadline
	// cannot participate in the stable identity of a mounted registration.
	if online := time.Now().Add(time.Minute); online.Before(until) {
		until = online
	}
	p.Request = d.Request{Namespace: obj.Namespace, Name: obj.Name, Platform: string(g.Identity.Platform), Project: g.Policy.Project, ConnectionSecret: g.Identity.Credential.Name,
		KubernetesVersion: s.KubernetesVersion, NodeRelease: f.Catalog.Approval.Version,
		Network:  d.Network{ID: g.Policy.NetworkID, NodeCIDR: f.NodeCIDR, PodCIDR: f.PodCIDR, ServiceCIDR: f.ServiceCIDR, CNI: "calico"},
		Endpoint: d.Endpoint{Mode: g.Policy.EndpointMode, Port: 6443}, ControlPlane: pool(f.ControlPlane, s.ControlPlaneReplicas), Workers: pool(f.Workers, s.WorkerReplicas)}
	p.Approvals = d.Approvals{Namespace: obj.Namespace, Name: obj.Name, Platform: p.Request.Platform, Project: g.Policy.Project, ConnectionSecret: g.Identity.Credential.Name,
		Principal: owner.Principal, PrincipalUID: owner.PrincipalUID, ValidUntil: until, ConnectionID: g.Binding.ConnectionID, DataSource: "zstack", WorkerCapacity: g.Policy.NodeQuota - 1,
		TemplateDigest: f.TemplateDigest, ControlPlane: f.ControlPlane, Workers: f.Workers, Network: f.Network, ImageID: g.Policy.ImageID, Artifact: f.Artifact, Catalog: f.Catalog, Inventory: f.Inventory}
	if err = p.online(ctx, r, f); err != nil {
		return nil, err
	}
	p.Approvals.ConnectionVerified = true
	if err = d.CheckResources(ctx, p.Request, p.Approvals); err != nil {
		return nil, err
	}
	// Validate the entire reserved pool against the observed L3 and DHCP
	// ranges. This checks membership only and allocates no address.
	prefix, err := netip.ParsePrefix(g.Policy.AddressPool)
	if err != nil {
		return nil, ErrEndpoint
	}
	grant := cloud.Grant{Target: cloud.Target{Key: network.Key{NetworkID: g.Policy.NetworkID}, Address: prefix.Addr().String()}, Reserved: g.Policy.AddressPool,
		ManagementCIDR: f.Network.ManagementCIDR, NodeCIDR: f.NodeCIDR, PodCIDR: f.PodCIDR, ServiceCIDR: f.ServiceCIDR}
	if grant.ValidateRanges(f.Network.Ranges) != c.NoFailure {
		return nil, ErrEndpoint
	}
	if err = r.reserve(ctx, p); err != nil {
		return nil, err
	}
	// Never approve capacity beyond this request's durable reservation.
	p.Approvals.WorkerCapacity = s.WorkerReplicas
	return p, nil
}

// ForSubmission refreshes all evidence and rechecks the reservation. The caller
// supplies E18's protected lease, never fields from the tenant request.
func (r *Resolver) ForSubmission(ctx context.Context, prior *Plan, ep d.EndpointApproval) (*Plan, error) {
	if prior == nil {
		return nil, ErrChanged
	}
	if err := r.current(ctx, prior); err != nil {
		return nil, err
	}
	p, err := r.Prepare(ctx, prior.Target)
	if err != nil {
		return nil, err
	}
	if p.Generation != prior.Generation || p.profileVersion != prior.profileVersion || p.Grant.Binding != prior.Grant.Binding {
		return nil, ErrChanged
	}
	return r.withEndpoint(ctx, p, ep)
}

// Published resolves a previously bound endpoint in one fresh online
// preflight. It accepts no prior plan. Allocation and initial submission
// still require separate Prepare and ForSubmission calls.
func (r *Resolver) Published(ctx context.Context, ref Target, current func(*Plan) (d.EndpointApproval, error)) (*Plan, error) {
	if current == nil {
		return nil, ErrEndpoint
	}
	p, err := r.Prepare(ctx, ref)
	if err != nil {
		return nil, err
	}
	ep, err := current(p)
	if err != nil {
		return nil, err
	}
	if err = r.current(ctx, p); err != nil {
		return nil, err
	}
	return r.withEndpoint(ctx, p, ep)
}

func (r *Resolver) withEndpoint(ctx context.Context, p *Plan, ep d.EndpointApproval) (*Plan, error) {
	pool, err := netip.ParsePrefix(p.Grant.Policy.AddressPool)
	reserved, rangeErr := netip.ParsePrefix(ep.Reserved)
	if err != nil || rangeErr != nil || !pool.Contains(reserved.Addr()) || reserved.Bits() < pool.Bits() ||
		ep.Mode != p.Grant.Policy.EndpointMode {
		return nil, ErrEndpoint
	}
	p.Request.Endpoint.Host = ep.Host
	p.Approvals.Endpoint = ep
	if _, err = d.Preflight(ctx, p.Request, p.Approvals); err != nil {
		return nil, err
	}
	if err = r.current(ctx, p); err != nil {
		return nil, err
	}
	return p, nil
}

// CheckCurrent fences a previously prepared plan before another allocator
// writes. It never acquires capacity or refreshes a stale plan in place.
func (r *Resolver) CheckCurrent(ctx context.Context, p *Plan) error {
	if p == nil || !p.Approvals.ConnectionVerified {
		return ErrChanged
	}
	return r.current(ctx, p)
}
