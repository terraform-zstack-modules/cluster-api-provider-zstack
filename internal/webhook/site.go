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

package webhook

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	platform "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
)

// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get
// +kubebuilder:rbac:groups=infrastructure.cluster.x-k8s.io,resources=zstackclusteridentities;zstackresourcepolicies,verbs=get
// +kubebuilder:rbac:groups=infrastructure.cluster.x-k8s.io,resources=zstackclusteridentities/status;zstackresourcepolicies/status,verbs=patch

// ErrSiteDenied deliberately conceals the existence of other tenants' resources.
var ErrSiteDenied = errors.New("site authorization denied")

// SiteBinding is the write fence to retain with a trusted approval. Credential
// rotation invalidates old approvals without changing connection or catalog IDs.
type SiteBinding struct {
	ConnectionID              string `json:"connectionID"`
	PolicyUID                 string `json:"policyUID"`
	PolicyGeneration          int64  `json:"policyGeneration"`
	CredentialResourceVersion string `json:"credentialResourceVersion"`
}

// SiteGrant contains administrator inputs for authenticated online preflight.
// Do not return this projection to requesters or serialize it in status.
type SiteGrant struct {
	Binding  SiteBinding
	Identity infrav1.ZStackClusterIdentitySpec
	Policy   infrav1.ZStackResourcePolicySpec
}

// SiteReader must use the live management API, never an informer cache.
// SystemNamespace comes from the operator, not the incoming declaration.
type SiteReader struct {
	API             client.Reader
	SystemNamespace string
}

// Resolve checks scope before reading Secret metadata. Caller authentication,
// request ownership and online account verification are separate gates.
func (r SiteReader) Resolve(ctx context.Context, namespace, identityName, policyName string, now time.Time) (SiteGrant, error) {
	if r.API == nil || now.IsZero() || namespace == r.SystemNamespace ||
		len(validation.IsDNS1123Label(namespace)) != 0 || len(validation.IsDNS1123Label(r.SystemNamespace)) != 0 ||
		len(validation.IsDNS1123Subdomain(policyName)) != 0 || len(validation.IsDNS1123Subdomain(identityName)) != 0 {
		return SiteGrant{}, ErrSiteDenied
	}
	var policy infrav1.ZStackResourcePolicy
	if r.API.Get(ctx, client.ObjectKey{Name: policyName}, &policy) != nil || policy.DeletionTimestamp != nil || policy.UID == "" || policy.Generation < 1 {
		return SiteGrant{}, ErrSiteDenied
	}
	p := policy.Spec
	if !policyApplies(p, namespace, identityName, now) {
		return SiteGrant{}, ErrSiteDenied
	}
	var ns corev1.Namespace
	if r.API.Get(ctx, client.ObjectKey{Name: namespace}, &ns) != nil || !matches(&ns, p.NamespaceSelector) ||
		ns.Labels[corev1.LabelMetadataName] != namespace || ns.Status.Phase != corev1.NamespaceActive {
		return SiteGrant{}, ErrSiteDenied
	}
	var identity infrav1.ZStackClusterIdentity
	if r.API.Get(ctx, client.ObjectKey{Name: identityName}, &identity) != nil || !matches(&identity, p.IdentityRef) || !r.trusts(ctx, identity.Spec) {
		return SiteGrant{}, ErrSiteDenied
	}
	credential := r.secretVersion(ctx, identity.Spec.Credential)
	if credential == "" {
		return SiteGrant{}, ErrSiteDenied
	}
	// A revocation can race the namespace, identity and credential reads.
	// Check the same generation again after those reads, ignoring status churn.
	var current infrav1.ZStackResourcePolicy
	if r.API.Get(ctx, client.ObjectKey{Name: policyName}, &current) != nil ||
		current.UID != policy.UID || current.Generation != policy.Generation || current.DeletionTimestamp != nil {
		return SiteGrant{}, ErrSiteDenied
	}
	return SiteGrant{
		Binding: SiteBinding{
			ConnectionID:              string(identity.UID),
			PolicyUID:                 string(policy.UID),
			PolicyGeneration:          policy.Generation,
			CredentialResourceVersion: credential,
		},
		Identity: identity.Spec, Policy: p,
	}, nil
}

// Revalidate re-reads the authorization immediately before a privileged write.
// Never silently substitute a fresh grant for a stale approval.
func (r SiteReader) Revalidate(ctx context.Context, namespace, identityName, policyName string, now time.Time, prior SiteBinding) error {
	grant, err := r.Resolve(ctx, namespace, identityName, policyName, now)
	if err != nil || grant.Binding != prior {
		return ErrSiteDenied
	}
	return nil
}

func matches(obj metav1.Object, ref infrav1.SiteReference) bool {
	return ref.UID != "" && obj.GetDeletionTimestamp() == nil && obj.GetName() == ref.Name && string(obj.GetUID()) == ref.UID
}

func (r SiteReader) secretVersion(ctx context.Context, ref infrav1.SiteReference) string {
	if len(validation.IsDNS1123Subdomain(ref.Name)) != 0 {
		return ""
	}
	var meta metav1.PartialObjectMetadata
	meta.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("Secret"))
	if r.API.Get(ctx, client.ObjectKey{Namespace: r.SystemNamespace, Name: ref.Name}, &meta) != nil || !matches(&meta, ref) {
		return ""
	}
	return meta.ResourceVersion
}

func (r SiteReader) trusts(ctx context.Context, spec infrav1.ZStackClusterIdentitySpec) bool {
	if spec.AllowInsecureHTTP {
		return platform.PrivateHTTPOrigin(spec.Endpoint) && spec.CA == (infrav1.SiteReference{}) && spec.CAResourceVersion == ""
	}
	return trustedOrigin(spec.Endpoint) && spec.Credential.Name != spec.CA.Name && spec.CAResourceVersion != "" && r.secretVersion(ctx, spec.CA) == spec.CAResourceVersion
}

func trustedOrigin(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || raw != "https://"+u.Host || strings.HasSuffix(raw, ":") {
		return false
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return false
		}
	}
	if addr, err := netip.ParseAddr(u.Hostname()); err == nil {
		return addr.Zone() == "" && !addr.IsUnspecified() && !addr.IsMulticast()
	}
	return len(validation.IsDNS1123Subdomain(u.Hostname())) == 0
}

func policyApplies(p infrav1.ZStackResourcePolicySpec, namespace, identityName string, now time.Time) bool {
	pool, err := netip.ParsePrefix(p.AddressPool)
	return p.Enabled && now.Before(p.ValidUntil.Time) && p.IdentityRef.Name == identityName &&
		p.NamespaceSelector.Name == namespace && err == nil && pool.Addr().Is4() && pool == pool.Masked()
}
