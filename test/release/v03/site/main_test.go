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

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	flow "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
)

const cloudName = "cloud"
const projectName = "project"
const tenantName = "tenant"

func uid(n int) string { return fmt.Sprintf("aaaaaaaa-bbbb-cccc-dddd-%012d", n) }
func id(n int) string  { return fmt.Sprintf("%032d", n) }

// Illustrative metadata only. No site authorization is produced for real use.
func fixture(t *testing.T) input {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	end := now.Add(time.Hour)
	pin := digest([]byte("example"))
	i := input{SystemNamespace: "protected", GatewayJournal: "gateway-journal", ProbeJournal: "probe-journal",
		IdentityName: "approved", ResourcePolicy: "policy", SubmitName: "submit", ScaleName: "resize",
		GatewayURL: "https://site.svc:8443/issuer", ListenerURL: "https://10.0.0.1:9443", Control: "10.0.0.1:9443",
		GatewaySPKI: pin[7:], CallerSPKI: pin, ListenerSHA256: pin[7:], VersionVerified: true,
		AllowCancellationRoute: true, AllowRetire: true,
		Management: delivery.ManagementTarget{Server: "https://10.0.0.2:6443", CASHA256: pin, SystemUID: "mgr"}}
	i.Identity = infra.ZStackClusterIdentitySpec{Platform: cloudName, Endpoint: "http://10.10.0.1:8080",
		AllowInsecureHTTP: true, ServerVersion: "5.7.0", Credential: infra.SiteReference{Name: "access", UID: uid(1)}}
	i.Policy = infra.ZStackResourcePolicySpec{IdentityRef: infra.SiteReference{Name: i.IdentityName, UID: uid(2)},
		NamespaceSelector: infra.SiteReference{Name: tenantName, UID: uid(3)}, AccountUUID: id(1), Project: projectName,
		NetworkID: id(2), ImageID: id(3), AddressPool: "10.1.0.1/32", Retirement: "Delay", AllowStopStart: true,
		EndpointMode: lease.ExternalTCP, Enabled: true, NodeQuota: 4, KubernetesVersion: "v1.37.4",
		ValidUntil: meta.NewTime(end)}
	i.Budget = approval.Budget{Nodes: 4, Project: i.Policy.Project, ValidUntil: end}
	e := &i.Enrollment
	e.Site.Scope.Namespace = tenantName
	e.Site.Scope.ConnectionID = uid(2)
	e.Site.Scope.Platform = cloudName
	e.Site.Scope.Project = i.Policy.Project
	e.Site.AccountUUID, e.Site.AccountType, e.Site.PrincipalUUID = id(1), "SubUser", id(4)
	e.ImageID, e.NetworkID = id(3), id(2)
	e.Owner = webhook.RequestOwner{Principal: "operator", PrincipalUID: "person", ConnectionID: uid(2), PolicyUID: uid(4)}
	a := &e.Permit
	a.Binding = webhook.SiteBinding{ConnectionID: uid(2), PolicyUID: uid(4), PolicyGeneration: 2,
		CredentialResourceVersion: "42"}
	a.ApprovalID, a.ValidUntil, a.LogValidUntil, a.MaxBootstrapBytes = id(5), end, end, 4096
	a.CAPZLogs, a.DeliveryVerified, a.MetadataIsolated, a.ProtectedBindings = true, true, true, true
	a.DedicatedRoot, a.RetentionVerified, a.NoManagedBackends, a.Capabilities = true, true, true, 1
	i.Guest.Subject.Owner, i.Guest.Subject.Binding = e.Owner, a.Binding
	w := &i.Guest.Window
	w.Opens, w.Closes, w.ValidUntil, w.ApprovalID, w.Scope = now, end, end, id(6), e.Site.Scope
	w.AllowRead, w.AllowCancel, w.AllowStopStart, w.AllowRemove, w.LoadProtected = true, true, true, true, true
	r := &i.Reservation
	r.Site = lease.Site{Platform: cloudName, ConnectionID: uid(2), Project: projectName, NetworkID: id(2),
		ServerVersion: i.Identity.ServerVersion, AccountUUID: id(1)}
	r.Host, r.IPSAN, r.Mode, r.Port = "10.1.0.1", "10.1.0.1", lease.ExternalTCP, 6443
	r.FrontendID, r.ListenerID, r.ReservationID, r.Owner = "front", "listener", "vip", "owner"
	r.Revision, r.ValidUntil = "rev", end
	r.Exclusive, r.DelegateMembers, r.PassThrough, r.RoutesVerified = true, true, true, true
	i.Ownership = lease.Observation{Frontend: r.Frontend, NoOtherUsers: true, PublishersAbsent: true, ObservedAt: now,
		ValidUntil: end, Revision: "stock", ReservationRevision: r.Revision}
	// Model a complete approval inside this isolated test only.
	var demo delivery.Approvals
	raw, err := os.ReadFile("../../../../internal/delivery/testdata/approvals.json")
	if err != nil || !decode(raw, &demo) {
		t.Fatal("fixture")
	}
	m := &demo.Artifact.PlatformImport
	m.Namespace, m.ConnectionID, m.Project = tenantName, uid(2), projectName
	m.ConnectionSecret, m.ImageID = "access", id(3)
	demo.Catalog.Imports[0].Mapping = *m
	demo.Catalog.Synthetic, demo.Artifact.Synthetic = false, false
	demo.Network.Ranges[0].NetworkID = id(2)
	demo.Network.Ranges[0].CIDR = "10.1.0.0/24"
	demo.Network.Ranges[0].Start, demo.Network.Ranges[0].End = "10.1.0.20", "10.1.0.65"
	demo.Network.Ranges[0].Gateway = "10.1.0.2"
	i.LogJSON = text(approval.LogReport{Platform: cloudName, ConnectionID: uid(2), Project: projectName, Account: id(1),
		NetworkID: id(2), Server: "5.7.0", SDK: "v0.0.10", ScannedAt: now, ValidUntil: end, Access: "Gateway", ImageID: id(3),
		NoSensitiveOutput: true, ImageDigest: demo.Artifact.BuildOutput.FileDigest,
		PlatformImageDigest: pin, ConfigurationDigest: pin}) + "\n"
	a.LogDigest = digest([]byte(i.LogJSON))
	i.Profile = approval.Profile{UserUUID: id(4), PolicyGeneration: 2, LogDigest: a.LogDigest, ConfigurationDigest: pin,
		PlatformImageDigest: pin, TemplateDigest: pin, ValidUntil: end}
	i.Profile.ControlPlane, i.Profile.Workers, i.Profile.Inventory = demo.ControlPlane, demo.Workers, demo.Inventory
	i.Profile.Network, i.Profile.Artifact, i.Profile.Catalog = demo.Network, demo.Artifact, demo.Catalog
	i.Profile.NodeCIDR, i.Profile.PodCIDR, i.Profile.ServiceCIDR = "10.1.0.0/24", "10.32.0.0/16", "10.96.0.0/16"
	return i
}

func TestInputs(t *testing.T) {
	i := fixture(t)
	root := t.TempDir()
	data := []byte(text(i))
	src := filepath.Join(root, "approved.json")
	if os.WriteFile(src, data, 0600) != nil {
		t.Fatal("write")
	}
	args := []string{src, digest(data), filepath.Join(root, "new")}
	if err := generate(args); err != nil {
		t.Fatal(err)
	}
	if generate(args) == nil {
		t.Fatal("overwrote output")
	}
	for _, change := range []func(*input){
		func(i *input) { i.Guest.Window.Binding.RequestUID = "not-known" },
		func(i *input) { i.Identity.AllowInsecureHTTP = false },
		func(i *input) { i.Ownership.NoOtherUsers = false },
		func(i *input) { i.LogJSON = strings.TrimSpace(i.LogJSON) },
		func(i *input) { i.Enrollment.Permit.CAPZLogs = false },
		func(i *input) { i.Enrollment.Owner.PrincipalUID = "" },
		func(i *input) { i.Reservation.RoutesVerified = false },
		func(i *input) { i.Guest.Window.AllowCancel = false },
		func(i *input) { i.Profile.Artifact.Synthetic = true },
		func(i *input) { i.Profile.TemplateDigest = "" },
		func(i *input) { i.Profile.ControlPlane.CPU = 2 },
		func(i *input) { i.Profile.Workers.RootDiskGiB = 1 },
		func(i *input) { i.Profile.Network.UDP4789Verified = false },
		func(i *input) { i.Profile.Inventory.Images = nil },
		func(i *input) { i.Control = "8.8.8.8:9443" },
		func(i *input) { i.ListenerURL = "https://10.0.0.2:9443" },
	} {
		bad := i
		change(&bad)
		if bad.check(time.Now()) == nil {
			t.Fatal("accepted invalid approval")
		}
	}
	ids := pins{}
	for file, obj := range i.objects() {
		kind := "ConfigMap"
		if _, ok := obj.(core.Secret); ok {
			kind = "Secret"
		}
		ids[kind+"/protected/"+strings.TrimSuffix(file, ".json")] = types.UID(uid(100 + len(ids)))
	}
	ids["ServiceAccount/tenant/submit"] = types.UID(uid(40))
	ids["ServiceAccount/tenant/resize"] = types.UID(uid(41))
	output, err := i.runtime(ids)
	if err != nil {
		t.Fatal(err)
	}
	var cfg flow.Config
	if !decode([]byte(text(output["site.json"])), &cfg) || cfg.SubmitUID != uid(40) || cfg.ScaleUID != uid(41) ||
		cfg.EvidenceUID == cfg.GuestEvidenceUID || output["revoke.json"] != nil {
		t.Fatal("scope")
	}
	ids["ServiceAccount/tenant/resize"] = types.UID(uid(40))
	if _, err = i.runtime(ids); err == nil {
		t.Fatal("reused service account")
	}
}

func TestNormalAccount(t *testing.T) {
	i := fixture(t)
	i.Identity.Platform = "zsvirt"
	i.Identity.ServerVersion = "1.2.0.5"
	e := &i.Enrollment
	e.Site.Scope.Platform = "zsvirt"
	i.Guest.Window.Scope = e.Site.Scope
	i.Profile.Artifact.PlatformImport.Platform = e.Site.Scope.Platform
	i.Profile.Catalog.Imports[0].Platform = e.Site.Scope.Platform
	i.Reservation.Platform = e.Site.Scope.Platform
	i.Reservation.ServerVersion = i.Identity.ServerVersion
	i.Ownership.Frontend = i.Reservation.Frontend
	var l approval.LogReport
	if !decode([]byte(i.LogJSON), &l) {
		t.Fatal("fixture")
	}
	l.Platform, l.Server, l.SDK = e.Site.Scope.Platform, i.Identity.ServerVersion, "v1.2.0"
	i.LogJSON = text(l)
	e.Permit.LogDigest = digest([]byte(i.LogJSON))
	i.Profile.LogDigest = e.Permit.LogDigest
	if i.check(time.Now()) == nil {
		t.Fatal("subuser")
	}
	e.Site.PrincipalUUID = e.Site.AccountUUID
	e.Site.AccountType = "Normal"
	i.Profile.UserUUID = ""
	if err := i.check(time.Now()); err != nil {
		t.Fatal(err)
	}
}
