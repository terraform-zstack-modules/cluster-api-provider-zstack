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

// Package registration resolves operator-controlled platform grants. It never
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

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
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
	Platform c.Platform             `json:"platform,omitempty"`
	Policy   infrav1.EndpointPolicy `json:"endpointPolicy,omitempty"`
	Frontend frontend               `json:"frontend,omitzero"`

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
	AllowInsecureHTTP bool          `json:"allowInsecureHTTP,omitempty"`
	Credential        string        `json:"connectionSecret"`
	CA                string        `json:"caSecret,omitempty"`
	NetworkID         string        `json:"networkID"`
	ImageID           string        `json:"imageID"`
	ControlPlane      shape         `json:"controlPlane"`
	Worker            shape         `json:"worker"`
	Reservation       reservation   `json:"reservation"`
	Evidence          evidence      `json:"evidence"`
	ValidUntil        time.Time     `json:"validUntil"`
}

type frontend struct {
	ID                 string `json:"id"`
	Listener           string `json:"listenerID"`
	Owner              string `json:"owner"`
	Grant              string `json:"grantID"`
	Revision           string `json:"revision"`
	Reserved           string `json:"reservedCIDR"`
	IPSAN              string `json:"ipSAN"`
	PassThrough        bool   `json:"passThrough"`
	NodeReturnRoute    bool   `json:"nodeReturnRoute"`
	HealthRoute        bool   `json:"healthRoute"`
	ExternalManagement bool   `json:"externalManagement"`
}

type shape struct {
	CPU         int32 `json:"cpu,omitempty"`
	MemoryBytes int64 `json:"memoryBytes,omitempty"`

	OfferingID  string `json:"offeringID,omitempty"`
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

const (
	cleanupStopStart = "StopStart"
	gatewayAccess    = "Gateway"
	nativeAccess     = "Native"
)

type nativeIsolation struct {
	UserUUID            string    `json:"userUUID"`
	ReportDigest        string    `json:"reportDigest"`
	ValidUntil          time.Time `json:"validUntil"`
	DefaultReadDisabled bool      `json:"defaultReadDisabled"`
	CrossTenantDenied   bool      `json:"crossTenantDenied"`
}

func (g grant) isolated() bool {
	n := g.Evidence.Native
	if g.Evidence.Access == gatewayAccess {
		return n == (nativeIsolation{})
	}
	return g.Platform == c.Cloud && g.Evidence.Access == nativeAccess && n.UserUUID != g.AccountUUID &&
		uuid.MatchString(n.UserUUID) && digest.MatchString(n.ReportDigest) && !n.ValidUntil.Before(g.ValidUntil) &&
		n.DefaultReadDisabled && n.CrossTenantDenied
}

type logIsolation struct {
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

type evidence struct {
	LogScope            string       `json:"logScope,omitempty"`
	RequestUID          string       `json:"requestUID,omitempty"`
	PlatformImageDigest string       `json:"platformImageDigest,omitempty"`
	ConfigurationDigest string       `json:"configurationDigest,omitempty"`
	LogIsolationDigest  string       `json:"logIsolationDigest,omitempty"`
	LogIsolation        logIsolation `json:"logIsolation,omitzero"`

	Native nativeIsolation `json:"nativeIsolation,omitzero"`

	Access        string `json:"access,omitempty"`
	CleanupMethod string `json:"cleanupMethod,omitempty"`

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

func (e evidence) valid(platform c.Platform) bool {
	sdk := "v0.0.10"
	if platform == c.ZSvirt {
		sdk = "v1.2.0"
	}
	return strings.TrimSpace(e.Server) != "" && e.SDK == sdk && e.Kubernetes == "v1.37.4" && e.Architecture == "x86_64" &&
		strings.TrimSpace(e.NodeRelease) != "" && digest.MatchString(e.ImageDigest) && digest.MatchString(e.RoleReportDigest) &&
		e.ImportVerified && e.ProfileVerified && e.ProtectedBindings && e.MetadataIsolated && e.DeliveryVerified && e.MaxBootstrapBytes > 0
}

func (r reservation) valid() bool {
	addr, err := netip.ParseAddr(r.Host)
	if err != nil || !addr.Is4() || !addr.IsGlobalUnicast() || strings.TrimSpace(r.ID) == "" || !r.Exclusive || !r.RouteVerified || !r.SANVerified {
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
	platform := g.Platform
	if platform == "" {
		platform = c.Cloud
	}
	return c.Scope{Platform: platform, Namespace: g.Namespace, ConnectionID: g.ConnectionID, Project: g.Project}
}

func (s shape) valid(legacy bool) bool {
	if s.RootDiskGiB <= 0 || s.RootDiskGiB > (1<<33)-1 {
		return false
	}
	if s.OfferingID != "" {
		return uuid.MatchString(s.OfferingID) && s.CPU == 0 && s.MemoryBytes == 0
	}
	return !legacy && s.CPU > 0 && s.MemoryBytes > 0
}

func (g grant) legacy() bool { return g.Platform == "" }

func (g grant) validMode(version int) bool {
	if version == 1 {
		return g.validLegacy()
	}
	return g.validExternal(version)
}

func (g grant) validLegacy() bool {
	return g.legacy() && g.Policy == "" && g.Frontend == (frontend{}) && g.Reservation.StaticIPAllowed &&
		g.Evidence.Access == "" && g.Evidence.CleanupMethod == "" && g.Evidence.Native == (nativeIsolation{}) &&
		g.Evidence.LogIsolation == (logIsolation{}) && g.Evidence.LogIsolationDigest == "" &&
		g.Evidence.ConfigurationDigest == "" && g.Evidence.PlatformImageDigest == ""
}

func (g grant) validExternal(version int) bool {
	if version != 2 || g.Policy != infrav1.EndpointExternal || g.Reservation.StaticIPAllowed ||
		!g.isolated() || !c.CleanupCompatible(g.Platform, g.Evidence.Server, g.Evidence.CleanupMethod) {
		return false
	}
	return g.Frontend.valid(g.Reservation)
}

func (f frontend) valid(r reservation) bool {
	for _, id := range []string{f.ID, f.Listener, f.Owner, f.Grant, f.Revision} {
		if id == "" || strings.TrimSpace(id) != id {
			return false
		}
	}
	reserved, err := netip.ParsePrefix(f.Reserved)
	node, _ := netip.ParsePrefix(r.NodeCIDR)
	ip, _ := netip.ParseAddr(r.Host)
	return err == nil && reserved == reserved.Masked() && reserved.Bits() >= node.Bits() && reserved.Contains(ip) &&
		ip != node.Addr() && node.Contains(ip.Next()) && f.IPSAN == ip.String() && f.PassThrough &&
		f.NodeReturnRoute && f.HealthRoute && f.ExternalManagement
}

func (g grant) validOrigin() bool {
	if g.AllowInsecureHTTP {
		return g.CA == "" && identity.PrivateHTTPOrigin(g.Endpoint)
	}
	u, err := url.Parse(g.Endpoint)
	return len(validation.IsDNS1123Subdomain(g.CA)) == 0 && err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && g.Endpoint == "https://"+u.Host
}

func (g grant) valid(version int) bool {
	if g.Evidence.LogScope != "" || g.Evidence.RequestUID != "" {
		if version != 2 || g.Evidence.Access != gatewayAccess || g.Evidence.LogScope != CAPZLogs || strings.TrimSpace(g.Evidence.RequestUID) == "" {
			return false
		}
	}
	for _, s := range []string{g.Tenant, g.ConnectionID, g.Project, g.ClusterUID, g.InfrastructureUID} {
		if s == "" || strings.TrimSpace(s) != s {
			return false
		}
	}
	if len(validation.IsDNS1123Label(g.Namespace)) != 0 || g.CA == g.Credential {
		return false
	}
	for _, name := range []string{g.ClusterName, g.Credential} {
		if len(validation.IsDNS1123Subdomain(name)) != 0 {
			return false
		}
	}
	for _, id := range []string{g.AccountUUID, g.NetworkID, g.ImageID} {
		if !uuid.MatchString(id) {
			return false
		}
	}
	return g.validOrigin() && g.ControlPlane.valid(g.legacy()) && g.Worker.valid(g.legacy()) &&
		g.Reservation.valid() && g.validMode(version) && g.Evidence.valid(g.scope().Platform)
}

// Match exactly one operator grant. Reject conflicting backend registrations
// and overlapping claims on one L3 IP rather than relying on file order.
func (d document) lookup(uid string) (grant, error) {
	var found grant
	for i, g := range d.Grants {
		if !g.valid(d.Version) {
			return grant{}, identity.ErrAccessDenied
		}
		if slices.ContainsFunc(d.Grants[:i], g.conflicts) {
			return grant{}, identity.ErrAccessDenied
		}
		if g.ClusterUID == uid {
			found = g
		}
	}
	if found.ClusterUID == "" || !time.Now().Before(found.ValidUntil) {
		return grant{}, identity.ErrAccessDenied
	}
	return found, nil
}

func (g grant) sharesLoginAcrossProjects(p grant) bool {
	// Clusters may share a project, but a login cannot authorize two scopes.
	if g.scope() != p.scope() && g.Namespace == p.Namespace && g.Credential == p.Credential {
		return true
	}
	if !g.legacy() && g.Platform == p.Platform && g.Endpoint == p.Endpoint && g.AccountUUID == p.AccountUUID &&
		(g.Project != p.Project || g.Tenant != p.Tenant) {
		return true
	}
	return false
}

func (g grant) conflicts(p grant) bool {
	if g.ClusterUID == p.ClusterUID || g.InfrastructureUID == p.InfrastructureUID || (g.Namespace == p.Namespace && g.ClusterName == p.ClusterName) {
		return true
	}
	if !g.legacy() && (g.Frontend.Listener == p.Frontend.Listener && g.Frontend.ID == p.Frontend.ID ||
		g.Endpoint == p.Endpoint && g.NetworkID == p.NetworkID && g.Reservation.Host == p.Reservation.Host) {
		return true
	}
	if g.sharesLoginAcrossProjects(p) {
		return true
	}
	if g.ConnectionID != p.ConnectionID {
		return false
	}
	if g.Platform != p.Platform || g.Endpoint != p.Endpoint || g.Evidence.Server != p.Evidence.Server {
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
	data, err := readProtected(f)
	if err != nil {
		return grant{}, err
	}
	var d document
	if violations, err := strict.UnmarshalStrict(data, &d); err != nil || len(violations) != 0 {
		return grant{}, identity.ErrAccessDenied
	}
	return d.lookup(uid)
}

func readProtected(f *os.File) ([]byte, error) {
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0222 != 0 || info.Size() > maxBytes {
		return nil, identity.ErrAccessDenied
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || len(data) > maxBytes {
		return nil, identity.ErrAccessDenied
	}

	return data, nil
}
