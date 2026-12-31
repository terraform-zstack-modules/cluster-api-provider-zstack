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

// Command site renders a new, single-tenant site from independently approved
// public metadata. It does not read Secrets, sign grants, deploy or freeze.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	strict "sigs.k8s.io/json"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	flow "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/enrollment"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/guest/policy"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/issuer"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
)

const (
	grants         = "capz-gateway-permits"
	ownership      = "capz-address-ownership"
	registration   = "capz-registration"
	cleanup        = "capz-cleanup"
	enrollmentName = "capz-site-enrollment"
	maintenance    = "capz-maintenance"
	cancellation   = "capz-cancellation"
	resize         = "capz-resizes"
	records        = "records.json"
)

type initial struct {
	Journal                                      string
	Opens, Closes                                time.Time
	ExclusiveNewClusters, AllowInitialRevocation bool
	BootstrapType                                core.SecretType
}
type input struct {
	Initial                                                                   *initial
	SystemNamespace, GatewayJournal, ProbeJournal                             string
	IdentityName, ResourcePolicy, SubmitName, ScaleName                       string
	Management                                                                delivery.ManagementTarget
	GatewayURL, GatewaySPKI, CallerSPKI, ListenerURL, ListenerSHA256, Control string
	AllowCancellationRoute, AllowRetire, VersionVerified                      bool
	Identity                                                                  infra.ZStackClusterIdentitySpec
	Policy                                                                    infra.ZStackResourcePolicySpec
	Enrollment                                                                enrollment.Enrollment
	Guest                                                                     policy.SiteApproval
	Reservation                                                               lease.Reservation
	Ownership                                                                 lease.Observation
	Budget                                                                    approval.Budget
	Profile                                                                   approval.Profile
	// Preserve log bytes including the final newline in the approved digest.
	LogJSON string
}

// Keys are kind/namespace/name, as returned by a metadata-only inventory.
type pins map[string]types.UID

var (
	errSite     = errors.New("site scope or issuer mismatch")
	errTrust    = errors.New("invalid credential or transport pins")
	errEvidence = errors.New("missing, inconsistent or expired site evidence")
	errPins     = errors.New("protected object pins missing or duplicated")
	hex64       = regexp.MustCompile("^[0-9a-f]{64}$")
	hex32       = regexp.MustCompile("^[0-9a-f]{32}$")
	guid        = regexp.MustCompile("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
)

func digest(b []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(b)) }
func decode(raw []byte, out any) bool {
	unknown, err := strict.UnmarshalStrict(raw, out)
	return err == nil && len(unknown) == 0
}

func (i input) names() error {
	s := i.Enrollment.Site.Scope
	seen := map[string]bool{}
	for _, n := range []string{i.SystemNamespace, s.Namespace, i.GatewayJournal, i.ProbeJournal} {
		if seen[n] || len(validation.IsDNS1123Label(n)) != 0 {
			return errSite
		}
		seen[n] = true
	}
	if a := i.Initial; a != nil {
		if !a.ExclusiveNewClusters || !a.AllowInitialRevocation || a.BootstrapType != core.SecretTypeBootstrapToken ||
			len(validation.IsDNS1123Label(a.Journal)) != 0 || seen[a.Journal] || a.Opens.IsZero() ||
			!a.Opens.Before(a.Closes) || a.Closes.After(i.Enrollment.Permit.ValidUntil) {
			return errSite
		}
	}
	for _, n := range []string{i.SubmitName, i.ScaleName, i.IdentityName, i.ResourcePolicy, i.Identity.Credential.Name} {
		if len(validation.IsDNS1123Subdomain(n)) != 0 {
			return errSite
		}
	}
	return nil
}
func (i input) scoped() error {
	if err := i.names(); err != nil {
		return err
	}
	e, p := i.Enrollment, i.Policy
	s, b, a := e.Site.Scope, e.Permit.Binding, e.Owner
	if i.SubmitName == i.ScaleName || !guid.MatchString(s.ConnectionID) || !guid.MatchString(b.PolicyUID) ||
		a.Principal == "" || strings.HasPrefix(a.Principal, "system:") || a.PrincipalUID == "" ||
		b.PolicyGeneration != i.Profile.PolicyGeneration || b.PolicyGeneration < 1 || b.CredentialResourceVersion == "" ||
		a.PolicyUID != b.PolicyUID || a.ConnectionID != s.ConnectionID || b.ConnectionID != s.ConnectionID ||
		p.NamespaceSelector.Name != s.Namespace || !guid.MatchString(p.NamespaceSelector.UID) ||
		p.IdentityRef.Name != i.IdentityName || p.IdentityRef.UID != s.ConnectionID || p.Project != s.Project ||
		p.AccountUUID != e.Site.AccountUUID || p.ImageID != e.ImageID || p.NetworkID != e.NetworkID ||
		!p.Enabled || !p.AllowStopStart || p.Retirement != "Delay" || p.EndpointMode != lease.ExternalTCP ||
		p.NodeQuota < 4 || i.Budget.Nodes < p.NodeQuota || i.Budget.Project != s.Project {
		return errSite
	}
	return nil
}
func (i input) check(now time.Time) error {
	if err := i.scoped(); err != nil {
		return err
	}
	if !i.trusted() {
		return errTrust
	}
	if !i.materials() || !i.catalog() || !i.logs(now) || !i.granted(now) || !i.reserved(now) {
		return errEvidence
	}
	return nil
}

func (i input) access() identity.GatewayAccess {
	id := i.Identity
	reg := identity.Registration{Tenant: i.Enrollment.Site.Scope.Namespace, Scope: i.Enrollment.Site.Scope,
		Endpoint: id.Endpoint, AllowInsecureHTTP: id.AllowInsecureHTTP, VersionVerified: i.VersionVerified,
		Credential: types.NamespacedName{Namespace: i.SystemNamespace, Name: id.Credential.Name}}
	if !id.AllowInsecureHTTP {
		reg.CA = types.NamespacedName{Namespace: i.SystemNamespace, Name: id.CA.Name}
	}
	return identity.GatewayAccess{Registration: reg, CredentialUID: types.UID(id.Credential.UID),
		CredentialVersion: i.Enrollment.Permit.Binding.CredentialResourceVersion,
		CAUID:             types.UID(id.CA.UID), CAVersion: id.CAResourceVersion}
}

func (i input) routes() bool {
	g, err := url.Parse(i.GatewayURL)
	l, parse := url.Parse(i.ListenerURL)
	a, e := netip.ParseAddrPort(strings.TrimPrefix(i.Management.Server, "https://"))
	return err == nil && parse == nil && e == nil && a.Addr().Is4() && a.Port() == 6443 &&
		i.Management.Server == "https://"+a.String() && i.Management.SystemUID != "" &&
		g.Hostname() != "" && l.Hostname() != "" && i.GatewayURL == "https://"+g.Host+"/issuer" &&
		i.ListenerURL == "https://"+l.Host && l.Host == i.Control
}
func (i input) trusted() bool {
	id, s := i.Identity, i.Enrollment.Site
	ca := id.CA.Name != "" && guid.MatchString(id.CA.UID) && id.CAResourceVersion != ""
	if id.AllowInsecureHTTP {
		ca = id.CA == (infra.SiteReference{}) && id.CAResourceVersion == ""
	}
	if !ca || !guid.MatchString(id.Credential.UID) || !i.access().Registration.ValidTrust() ||
		!i.VersionVerified || !i.AllowCancellationRoute || !i.AllowRetire ||
		!i.routes() ||
		!hex64.MatchString(i.GatewaySPKI) || !hex64.MatchString(i.ListenerSHA256) ||
		!hex64.MatchString(strings.TrimPrefix(i.CallerSPKI, "sha256:")) || len(i.CallerSPKI) != 71 ||
		!hex64.MatchString(strings.TrimPrefix(i.Management.CASHA256, "sha256:")) || len(i.Management.CASHA256) != 71 ||
		c.Platform(id.Platform) != s.Scope.Platform || !hex32.MatchString(s.PrincipalUUID) ||
		!hex32.MatchString(s.AccountUUID) {
		return false
	}
	switch s.Scope.Platform {
	case c.Cloud:
		return s.AccountType == "SubUser" && s.PrincipalUUID != s.AccountUUID && i.Profile.UserUUID == s.PrincipalUUID
	case c.ZSvirt:
		return s.AccountType == "Normal" && s.PrincipalUUID == s.AccountUUID && i.Profile.UserUUID == ""
	}
	return false
}

func (i input) materials() bool {
	for _, v := range []string{i.Enrollment.ImageID, i.Enrollment.NetworkID} {
		if !hex32.MatchString(v) || strings.Trim(v, "0") == "" {
			return false
		}
	}
	p := i.Profile
	for _, v := range []string{p.ConfigurationDigest, p.TemplateDigest, p.PlatformImageDigest,
		p.Artifact.BuildOutput.FileDigest} {
		hash, ok := strings.CutPrefix(v, "sha256:")
		if !ok || !hex64.MatchString(hash) || strings.Trim(hash, "0") == "" {
			return false
		}
	}
	return true
}

func (i input) catalog() bool {
	p, owner, s := i.Profile, i.Enrollment.Owner, i.Enrollment.Site.Scope
	// Exercise the actual delivery validator before publishing the protected
	// objects. The example request is local only. No UID or quota is issued.
	pool := func(v delivery.Shape, count int32) delivery.Pool {
		return delivery.Pool{Offering: v.Offering, CPU: v.CPU, MemoryBytes: v.MemoryBytes,
			RootDiskGiB: v.RootDiskGiB, Replicas: count}
	}
	r := delivery.Request{Namespace: s.Namespace, Name: "demo-" + string(s.Platform), Platform: string(s.Platform),
		Project: s.Project, ConnectionSecret: i.Identity.Credential.Name, KubernetesVersion: i.Policy.KubernetesVersion,
		NodeRelease: p.Catalog.Approval.Version, Endpoint: delivery.Endpoint{Mode: i.Policy.EndpointMode, Port: 6443},
		Network: delivery.Network{ID: i.Enrollment.NetworkID, NodeCIDR: p.NodeCIDR, PodCIDR: p.PodCIDR,
			ServiceCIDR: p.ServiceCIDR, CNI: "calico"},
		ControlPlane: pool(p.ControlPlane, 1), Workers: pool(p.Workers, 2)}
	a := delivery.Approvals{Namespace: s.Namespace, Name: r.Name, Platform: r.Platform, Project: s.Project,
		ConnectionSecret: r.ConnectionSecret, Principal: owner.Principal, PrincipalUID: owner.PrincipalUID,
		ConnectionID: s.ConnectionID, ConnectionVerified: i.VersionVerified, ValidUntil: p.ValidUntil,
		WorkerCapacity: i.Policy.NodeQuota - 1, TemplateDigest: p.TemplateDigest, DataSource: "zstack",
		ImageID: i.Enrollment.ImageID, Network: p.Network, ControlPlane: p.ControlPlane, Workers: p.Workers,
		Catalog: p.Catalog, Artifact: p.Artifact, Inventory: p.Inventory}
	if delivery.CheckResources(context.Background(), r, a) != nil {
		return false
	}
	g := cloud.Grant{
		Target:   cloud.Target{Key: network.Key{NetworkID: i.Enrollment.NetworkID}, Address: i.Reservation.Host},
		Reserved: i.Policy.AddressPool, ManagementCIDR: p.Network.ManagementCIDR, NodeCIDR: p.NodeCIDR,
		PodCIDR: p.PodCIDR, ServiceCIDR: p.ServiceCIDR}
	return g.ValidateRanges(p.Network.Ranges) == c.NoFailure
}

func (i input) logs(now time.Time) bool {
	var l approval.LogReport
	e, p := i.Enrollment, i.Profile
	sdk := map[c.Platform]string{c.Cloud: "v0.0.10", c.ZSvirt: "v1.2.0"}
	return decode([]byte(i.LogJSON), &l) && l.NoSensitiveOutput && !l.ScannedAt.IsZero() && !l.ScannedAt.After(now) &&
		l.Platform == e.Site.Scope.Platform && l.Access == "Gateway" && l.SDK == sdk[l.Platform] &&
		l.ConnectionID == e.Site.Scope.ConnectionID && l.Project == e.Site.Scope.Project && l.Account == e.Site.AccountUUID &&
		l.NetworkID == e.NetworkID && l.ImageID == e.ImageID && l.Server == i.Identity.ServerVersion &&
		l.ImageDigest == p.Artifact.BuildOutput.FileDigest && l.ConfigurationDigest == p.ConfigurationDigest &&
		l.PlatformImageDigest == p.PlatformImageDigest && p.LogDigest == digest([]byte(i.LogJSON)) &&
		p.LogDigest == e.Permit.LogDigest && l.ValidUntil.Equal(e.Permit.LogValidUntil) &&
		!p.Artifact.Synthetic && p.Artifact.BuildInput.Kubernetes == i.Policy.KubernetesVersion
}

func (i input) granted(now time.Time) bool {
	a, w := i.Enrollment.Permit, i.Guest.Window
	if slices.ContainsFunc([]time.Time{i.Budget.ValidUntil, i.Profile.ValidUntil, i.Policy.ValidUntil.Time,
		a.ValidUntil, a.LogValidUntil, i.Reservation.ValidUntil, i.Ownership.ValidUntil, w.ValidUntil}, w.Closes.After) {
		return false
	}
	return i.Guest.Subject.Owner == i.Enrollment.Owner && i.Guest.Subject.Binding == a.Binding &&
		w.Binding == (lease.Binding{}) && w.Scope == i.Enrollment.Site.Scope && w.AllowRead && w.AllowRemove &&
		w.AllowCancel && w.AllowStopStart && w.LoadProtected && !w.Opens.IsZero() && w.Opens.Before(w.Closes) &&
		now.Before(w.Closes) && hex32.MatchString(w.ApprovalID) && strings.Trim(w.ApprovalID, "0") != "" &&
		a.ApprovalID != w.ApprovalID && hex32.MatchString(a.ApprovalID) && strings.Trim(a.ApprovalID, "0") != "" &&
		a.ReservationRevision == "" && a.Capabilities == c.Allowed && a.CAPZLogs && a.ProtectedBindings &&
		a.MetadataIsolated && a.DeliveryVerified && a.DedicatedRoot && a.RetentionVerified &&
		a.NoManagedBackends && a.MaxBootstrapBytes > 0
}

func (i input) reserved(now time.Time) bool {
	r, s := i.Reservation, i.Enrollment.Site
	prefix, err := netip.ParsePrefix(i.Policy.AddressPool)
	ip, e := netip.ParseAddr(r.Host)
	control, parse := netip.ParseAddrPort(i.Control)
	return e == nil && ip.Is4() && err == nil && prefix.Contains(ip) && parse == nil &&
		control.Addr().Is4() && control.Addr().IsPrivate() && control.Port() > 0 &&
		r.Host == r.IPSAN && r.Port == 6443 && r.Mode == lease.ExternalTCP && r.Platform == s.Scope.Platform &&
		r.ServerVersion == i.Identity.ServerVersion && r.Project == s.Scope.Project && r.AccountUUID == s.AccountUUID &&
		r.ConnectionID == s.Scope.ConnectionID && r.NetworkID == i.Enrollment.NetworkID && r.Owner != "" &&
		r.FrontendID != "" && r.ListenerID != "" && r.ReservationID != "" && r.Exclusive && r.PassThrough &&
		r.DelegateMembers && r.RoutesVerified && r.Revision != "" && i.independent(now)
}
func (i input) independent(now time.Time) bool {
	v, r := i.Ownership, i.Reservation
	return v.Frontend == r.Frontend &&
		v.ReservationRevision == r.Revision && v.NoOtherUsers && v.PublishersAbsent && v.Revision != "" &&
		v.Fenced == (lease.Binding{}) && v.Publisher == (lease.Binding{}) && !v.ObservedAt.IsZero() &&
		!v.ObservedAt.After(now)
}

func text(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic("cannot encode site input")
	}
	return string(b)
}

func (i input) objects() map[string]any {
	e := i.Enrollment
	k := string(e.Site.Scope.Platform) + "/" + e.Site.AccountUUID
	budget := map[string]any{"revision": 0, "budgets": map[string]approval.Budget{k: i.Budget}, "holds": map[string]any{}}
	host := i.Reservation.Host
	out := map[string]any{}
	for n, data := range map[string]map[string]string{
		grants:                              {"permits.json": "[]", "listener.json": "[]"},
		ownership:                           {records: text(map[string]lease.Observation{host: i.Ownership})},
		lease.IPAMName:                      {records: text(map[string]lease.Reservation{host: i.Reservation})},
		lease.LedgerName:                    {records: `{"revision":0,"holds":{}}`},
		lease.ProviderName:                  {records: "{}"},
		approval.LedgerName:                 {"ledger.json": text(budget)},
		"capz-profile-" + e.Owner.PolicyUID: {"log.json": i.LogJSON, "profile.json": text(i.Profile)},
		enrollmentName:                      {"enrollment.json": text(e)},
		policy.EvidenceName:                 {"site.json": text(i.Guest)},
		gateway.EvidenceName:                {}, maintenance: {}, cancellation: {}, resize: {},
	} {
		out[n+".json"] = core.ConfigMap{TypeMeta: meta.TypeMeta{APIVersion: "v1", Kind: "ConfigMap"},
			ObjectMeta: meta.ObjectMeta{Namespace: i.SystemNamespace, Name: n}, Data: data}
	}
	for n, data := range map[string]map[string]string{
		registration: {"registration.json": `{"version":2,"grants":[]}`, "receipts.json": "{}"},
		cleanup:      {},
	} {
		out[n+".json"] = core.Secret{TypeMeta: meta.TypeMeta{APIVersion: "v1", Kind: "Secret"},
			ObjectMeta: meta.ObjectMeta{Namespace: i.SystemNamespace, Name: n}, Type: core.SecretTypeOpaque, StringData: data}
	}
	return out
}

func (i input) runtime(ids pins) (map[string]any, error) {
	e := i.Enrollment
	s := e.Site.Scope
	names := map[string]types.UID{}
	seen := map[types.UID]bool{}
	for name, obj := range i.objects() {
		kind := "ConfigMap"
		if _, ok := obj.(core.Secret); ok {
			kind = "Secret"
		}
		n := strings.TrimSuffix(name, ".json")
		names[n] = ids[kind+"/"+i.SystemNamespace+"/"+n]
	}
	const submit = "Submit"
	const scale = "Scale"
	names[submit] = ids["ServiceAccount/"+s.Namespace+"/"+i.SubmitName]
	names[scale] = ids["ServiceAccount/"+s.Namespace+"/"+i.ScaleName]
	if len(names) != len(ids) {
		return nil, errPins
	}
	for _, uid := range names {
		if !guid.MatchString(string(uid)) || seen[uid] || string(uid) == e.Owner.PrincipalUID {
			return nil, errPins
		}
		seen[uid] = true
	}
	cfg := flow.Config{Site: e.Site, Owner: e.Owner, Binding: e.Permit.Binding, ImageID: e.ImageID,
		RegistrationUID: names[registration], EnrollmentUID: names[enrollmentName], ResizeUID: names[resize],
		MaintenanceUID: names[maintenance], CleanupUID: names[cleanup], PolicyUID: names[grants],
		EvidenceUID: names[gateway.EvidenceName], GuestEvidenceUID: names[policy.EvidenceName],
		CancelUID:              names[cancellation],
		AllowCancellationRoute: i.AllowCancellationRoute, Management: i.Management, GatewayJournal: i.GatewayJournal,
		ProbeJournal: i.ProbeJournal, GatewayURL: i.GatewayURL, GatewaySPKI: i.GatewaySPKI, ListenerURL: i.ListenerURL,
		SubmitName: i.SubmitName, SubmitUID: string(names[submit]), ScaleName: i.ScaleName, ScaleUID: string(names[scale])}
	signer := issuer.Config{Site: e.Site, Owner: e.Owner, Binding: e.Permit.Binding, ImageID: e.ImageID,
		NetworkID:       e.NetworkID,
		SystemNamespace: i.SystemNamespace, ResourcePolicy: i.ResourcePolicy, IdentityName: i.IdentityName,
		RegistrationFile: "/etc/capz/registration.json", PolicyName: grants, PolicyUID: cfg.PolicyUID,
		RegistrationUID: cfg.RegistrationUID, EnrollmentUID: cfg.EnrollmentUID, EvidenceUID: cfg.EvidenceUID,
		GuestUID: cfg.GuestEvidenceUID, AllowRetire: i.AllowRetire, ListenerSHA256: i.ListenerSHA256,
		ValidUntil: i.Policy.ValidUntil.Time, LogDigest: e.Permit.LogDigest}
	p := i.Profile
	q := cloud.CatalogQuery{Scope: s, AccountUUID: e.Site.AccountUUID, UserUUID: p.UserUUID,
		ServerVersion: i.Identity.ServerVersion, ImageID: e.ImageID,
		NetworkID:    e.NetworkID,
		Architecture: p.Artifact.BuildInput.Architecture, VirtualBytes: p.Artifact.BuildOutput.VirtualBytes,
		Offerings: []string{p.ControlPlane.Offering, p.Workers.Offering}, Ranges: p.Network.Ranges}
	platform := gateway.Platform{EvidenceUID: cfg.EvidenceUID, Site: e.Site, PolicyName: grants, PolicyUID: cfg.PolicyUID,
		Access: i.access(), Catalog: q, MaxBootstrapBytes: e.Permit.MaxBootstrapBytes,
		ProtectedBindings: e.Permit.ProtectedBindings}
	server := map[string]any{"Platform": platform, "Listen": "PodIP", "StateDirectory": "/state/ledger",
		"CallerSPKI": i.CallerSPKI, "ClientCA": "/tls/client-ca.crt", "Certificate": "/tls/tls.crt", "Key": "/tls/tls.key"}
	listener := map[string]any{"SystemNamespace": i.SystemNamespace, "Namespace": s.Namespace, "Control": i.Control,
		"Frontend": i.Reservation.Frontend, "LedgerUID": names[lease.LedgerName], "IPAMUID": names[lease.IPAMName],
		"InventoryUID": names[lease.ProviderName], "OwnershipUID": names[ownership], "PolicyUID": cfg.PolicyUID}
	files := map[string]any{"site.json": cfg, "issuer.json": signer, "gateway.json": server, "listener.json": listener}
	if a := i.Initial; a != nil {
		files["revoke.json"] = map[string]any{"Journal": a.Journal, "Opens": a.Opens, "Closes": a.Closes,
			"ExclusiveNewClusters": a.ExclusiveNewClusters, "AllowInitialRevocation": a.AllowInitialRevocation,
			"BootstrapType": a.BootstrapType, "SystemNamespace": i.SystemNamespace, "ProbeJournal": i.ProbeJournal,
			"EnrollmentUID": cfg.EnrollmentUID, "RegistrationUID": cfg.RegistrationUID, "EvidenceUID": cfg.EvidenceUID,
			"ManagementUID": i.Management.SystemUID, "Enrollment": e,
			"MaintenanceUID": cfg.MaintenanceUID, "LedgerUID": names[lease.LedgerName],
			"Frontend": i.Reservation.Frontend, "Revision": i.Reservation.Revision}
	}
	return files, nil
}

func generate(args []string) error {
	if len(args) != 3 && len(args) != 5 {
		return errors.New("usage: site APPROVED.json sha256:EXPECTED NEW_DIRECTORY [PINS.json sha256:EXPECTED_PINS]")
	}
	b, err := os.ReadFile(args[0])
	var i input
	if err != nil || len(b) > 2<<20 || digest(b) != args[1] || !decode(b, &i) {
		return errors.New("unapproved site input")
	}
	if err = i.check(time.Now()); err != nil {
		return err
	}
	files := i.objects()
	if len(args) == 5 {
		var ids pins
		raw, e := os.ReadFile(args[3])
		if e != nil || digest(raw) != args[4] || !decode(raw, &ids) {
			return errPins
		}
		files, err = i.runtime(ids)
		if err != nil {
			return err
		}
	}
	dir := filepath.Clean(args[2])
	if os.Mkdir(dir, 0700) != nil {
		return errors.New("need new private directory")
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(dir)
		}
	}()
	for name, v := range files {
		raw, e := json.MarshalIndent(v, "", "  ")
		if e != nil || os.WriteFile(filepath.Join(dir, name), append(raw, '\n'), 0600) != nil {
			return errors.New("failed to render site")
		}
	}
	ok = true
	return nil
}

func main() {
	if err := generate(os.Args[1:]); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
