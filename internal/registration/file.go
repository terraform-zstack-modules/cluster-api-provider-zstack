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

// Package registration resolves operator-controlled Cloud grants. It never
// accepts backend URLs, trust roots or release evidence from tenant objects.
package registration

import (
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/util/validation"
	strict "sigs.k8s.io/json"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
)

const maxBytes = 1 << 20

type document struct {
	Version int     `json:"version"`
	Grants  []grant `json:"grants"`
}

type recyclePolicy struct {
	Mode              string `json:"mode"`
	DedicatedRoot     bool   `json:"dedicatedRoot"`
	RetentionVerified bool   `json:"retentionVerified"`
	NoManagedBackends bool   `json:"noManagedBackends"`
}

func (p recyclePolicy) allowed() bool {
	return p.Mode == "Delay" && p.DedicatedRoot && p.RetentionVerified && p.NoManagedBackends
}

type grant struct {
	Retirement        recyclePolicy `json:"retirement"`
	Tenant            string        `json:"tenant"`
	Namespace         string        `json:"namespace"`
	ClusterName       string        `json:"clusterName"`
	ClusterUID        string        `json:"clusterUID"`
	InfrastructureUID string        `json:"infrastructureUID"`
	ConnectionID      string        `json:"connectionID"`
	Project           string        `json:"project"`
	AccountUUID       string        `json:"accountUUID"`
	Endpoint          string        `json:"endpoint"`
	Credential        string        `json:"connectionSecret"`
	CA                string        `json:"caSecret"`
	NetworkID         string        `json:"networkID"`
	ImageID           string        `json:"imageID"`
	ControlPlane      shape         `json:"controlPlane"`
	Worker            shape         `json:"worker"`
	Reservation       reservation   `json:"reservation"`
	Evidence          evidence      `json:"evidence"`
	ValidUntil        time.Time     `json:"validUntil"`
}

type shape struct {
	OfferingID  string `json:"offeringID"`
	RootDiskGiB int64  `json:"rootDiskGiB"`
}

type reservation struct {
	ID              string `json:"id"`
	Host            string `json:"host"`
	ManagementCIDR  string `json:"managementCIDR"`
	NodeCIDR        string `json:"nodeCIDR"`
	PodCIDR         string `json:"podCIDR"`
	ServiceCIDR     string `json:"serviceCIDR"`
	Exclusive       bool   `json:"exclusive"`
	StaticIPAllowed bool   `json:"staticIPAllowed"`
	RouteVerified   bool   `json:"routeVerified"`
	SANVerified     bool   `json:"sanVerified"`
}

type evidence struct {
	Server            string `json:"serverVersion"`
	SDK               string `json:"sdkVersion"`
	Kubernetes        string `json:"kubernetesVersion"`
	Architecture      string `json:"architecture"`
	NodeRelease       string `json:"nodeRelease"`
	ImageDigest       string `json:"imageDigest"`
	RoleReportDigest  string `json:"roleReportDigest"`
	ImportVerified    bool   `json:"importVerified"`
	ProfileVerified   bool   `json:"profileVerified"`
	ProtectedBindings bool   `json:"protectedBindings"`
	MetadataIsolated  bool   `json:"metadataIsolated"`
	DeliveryVerified  bool   `json:"deliveryVerified"`
	MaxBootstrapBytes int    `json:"maxBootstrapBytes"`
}

var (
	uuid   = regexp.MustCompile("^[0-9a-f]{32}$")
	digest = regexp.MustCompile("^sha256:[0-9a-f]{64}$")
)

func (e evidence) valid() bool {
	return strings.TrimSpace(e.Server) != "" && e.SDK == "v0.0.10" && e.Kubernetes == "v1.37.4" && e.Architecture == "x86_64" &&
		strings.TrimSpace(e.NodeRelease) != "" && digest.MatchString(e.ImageDigest) && digest.MatchString(e.RoleReportDigest) &&
		e.ImportVerified && e.ProfileVerified && e.ProtectedBindings && e.MetadataIsolated && e.DeliveryVerified && e.MaxBootstrapBytes > 0
}

func (r reservation) valid() bool {
	addr, err := netip.ParseAddr(r.Host)
	if err != nil || !addr.Is4() || !addr.IsGlobalUnicast() || strings.TrimSpace(r.ID) == "" || !r.Exclusive || !r.RouteVerified || !r.SANVerified || !r.StaticIPAllowed {
		return false
	}
	var networks []netip.Prefix
	for _, raw := range []string{r.NodeCIDR, r.ManagementCIDR, r.PodCIDR, r.ServiceCIDR} {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() {
			return false
		}
		if slices.ContainsFunc(networks, prefix.Overlaps) {
			return false
		}
		networks = append(networks, prefix)
	}
	return networks[0].Contains(addr)
}

func (g grant) scope() c.Scope {
	return c.Scope{Platform: c.Cloud, Namespace: g.Namespace, ConnectionID: g.ConnectionID, Project: g.Project}
}

func (g grant) valid() bool {
	for _, s := range []string{g.Tenant, g.ConnectionID, g.Project, g.ClusterUID, g.InfrastructureUID} {
		if s == "" || strings.TrimSpace(s) != s {
			return false
		}
	}
	if len(validation.IsDNS1123Label(g.Namespace)) != 0 || g.CA == g.Credential {
		return false
	}
	for _, name := range []string{g.ClusterName, g.CA, g.Credential} {
		if len(validation.IsDNS1123Subdomain(name)) != 0 {
			return false
		}
	}
	for _, id := range []string{g.AccountUUID, g.NetworkID, g.ImageID, g.ControlPlane.OfferingID, g.Worker.OfferingID} {
		if !uuid.MatchString(id) {
			return false
		}
	}
	u, err := url.Parse(g.Endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || g.Endpoint != "https://"+u.Host {
		return false
	}
	return g.ControlPlane.RootDiskGiB > 0 && g.Worker.RootDiskGiB > 0 && g.Reservation.valid() && g.Evidence.valid()
}

// Match exactly one operator grant. Reject conflicting backend registrations
// and overlapping claims on one L3 IP rather than relying on file order.
func (d document) lookup(uid string) (grant, error) {
	var found grant
	for i, g := range d.Grants {
		if !g.valid() {
			return grant{}, identity.ErrAccessDenied
		}
		if slices.ContainsFunc(d.Grants[:i], g.conflicts) {
			return grant{}, identity.ErrAccessDenied
		}
		if g.ClusterUID == uid {
			found = g
		}
	}
	if d.Version != 1 || found.ClusterUID == "" || !time.Now().Before(found.ValidUntil) {
		return grant{}, identity.ErrAccessDenied
	}
	return found, nil
}

func (g grant) conflicts(p grant) bool {
	if g.ClusterUID == p.ClusterUID || g.InfrastructureUID == p.InfrastructureUID || (g.Namespace == p.Namespace && g.ClusterName == p.ClusterName) {
		return true
	}
	if g.ConnectionID != p.ConnectionID {
		return g.Namespace == p.Namespace && g.Credential == p.Credential
	}
	if g.Endpoint != p.Endpoint || g.Evidence.Server != p.Evidence.Server {
		return true
	}
	if g.scope() == p.scope() && (g.Tenant != p.Tenant || g.AccountUUID != p.AccountUUID || g.CA != p.CA || g.Credential != p.Credential) {
		return true
	}
	if g.scope() == p.scope() && g.ImageID == p.ImageID && (g.Evidence.ImageDigest != p.Evidence.ImageDigest ||
		g.Evidence.RoleReportDigest != p.Evidence.RoleReportDigest || g.Evidence.NodeRelease != p.Evidence.NodeRelease) {
		return true
	}
	return g.NetworkID == p.NetworkID && (g.Reservation.ID == p.Reservation.ID || g.Reservation.Host == p.Reservation.Host)
}

// Reopen on every authorization so an atomic projected-volume replacement,
// expiry or removal takes effect without restarting the manager.
func (s Store) read(uid string) (grant, error) {
	if !filepath.IsAbs(s.Path) {
		return grant{}, identity.ErrAccessDenied
	}
	f, err := os.Open(s.Path)
	if err != nil {
		return grant{}, identity.ErrAccessDenied
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0222 != 0 || info.Size() > maxBytes {
		return grant{}, identity.ErrAccessDenied
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || len(data) > maxBytes {
		return grant{}, identity.ErrAccessDenied
	}
	var d document
	if violations, err := strict.UnmarshalStrict(data, &d); err != nil || len(violations) != 0 {
		return grant{}, identity.ErrAccessDenied
	}
	return d.lookup(uid)
}
