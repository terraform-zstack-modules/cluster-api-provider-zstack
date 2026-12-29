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

package vip

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	d "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/templates/endpoint/cloud"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/templates/endpoint/zsvirt"
)

const system = "capz-system"

type simulatedAuthority struct{}

func (simulatedAuthority) CheckCurrent(context.Context, *approval.Plan) error { return nil }

func records(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Keep the original expired, synthetic catalog on disk. Only the test's copy
// models a site whose independent TCP approval has been refreshed.
func fixture(t *testing.T, platform c.Platform) (lease.Manager, *approval.Plan, lease.Observation, *core.ConfigMap) {
	t.Helper()
	g := NewWithT(t)
	p := &approval.Plan{Generation: 1}
	r, a := &p.Request, &p.Approvals
	for file, v := range map[string]any{"request": r, "approvals": a} {
		raw, err := os.ReadFile("../../delivery/testdata/" + file + ".json")
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(json.Unmarshal(raw, v)).To(Succeed())
	}
	g.Expect(a.Artifact.Synthetic && a.Catalog.Synthetic && time.Now().After(a.ValidUntil)).To(BeTrue())
	a.Artifact.Synthetic, a.Catalog.Synthetic = false, false
	a.ValidUntil = time.Now().Add(time.Hour)
	a.Platform, r.Platform = string(platform), string(platform)
	a.Artifact.PlatformImport.Platform, a.Catalog.Imports[0].Platform = platform, platform
	a.Network.Ranges[0].Start = "10.20.0.100"
	r.Endpoint.Mode = lease.ExternalTCP
	p.Grant.Identity.Platform = infra.Platform(platform)
	p.Grant.Identity.Credential.Name = r.ConnectionSecret
	p.Grant.Identity.ServerVersion = "synthetic"
	p.Grant.Identity.Endpoint = "https://site.example"
	p.Grant.Binding = webhook.SiteBinding{ConnectionID: a.ConnectionID, PolicyUID: "policy"}
	p.Grant.Policy = infra.ZStackResourcePolicySpec{EndpointMode: r.Endpoint.Mode, AddressPool: r.Endpoint.Host + "/32", Project: r.Project, NetworkID: r.Network.ID, AccountUUID: "synthetic-account"}
	owner := webhook.RequestOwner{Principal: a.Principal, ConnectionID: a.ConnectionID, PolicyUID: p.Grant.Binding.PolicyUID}
	req := &infra.ZStackClusterRequest{ObjectMeta: meta.ObjectMeta{
		Namespace: r.Namespace, Name: r.Name, UID: "request-uid", Generation: p.Generation,
		Finalizers: []string{infra.RequestFinalizer}, Annotations: map[string]string{infra.RequestOwnerAnnotation: records(t, owner)}}}
	p.Target = approval.Target{Key: client.ObjectKeyFromObject(req), UID: req.UID}
	f := lease.Frontend{
		Site: lease.Site{Platform: platform, ServerVersion: p.Grant.Identity.ServerVersion,
			ConnectionID: a.ConnectionID, AccountUUID: p.Grant.Policy.AccountUUID, Project: r.Project, NetworkID: r.Network.ID},
		Mode: lease.ExternalTCP, Host: r.Endpoint.Host, Port: 6443,
		ReservationID: a.Endpoint.ID, FrontendID: "frontend", ListenerID: "listener", Owner: "network-team"}
	ipam := lease.Reservation{Frontend: f, Revision: "assignment", ValidUntil: a.ValidUntil, Exclusive: true, PassThrough: true, DelegateMembers: true, RoutesVerified: true, IPSAN: f.Host}
	observation := lease.Observation{Frontend: f, Revision: "provider", ReservationRevision: ipam.Revision, ObservedAt: time.Now(), ValidUntil: a.ValidUntil, NoOtherUsers: true, PublishersAbsent: true}
	config := func(name, data string) *core.ConfigMap {
		return &core.ConfigMap{ObjectMeta: meta.ObjectMeta{Namespace: system, Name: name, UID: "test-uid"}, Data: map[string]string{"records.json": data}}
	}
	stock := config(lease.ProviderName, records(t, map[string]lease.Observation{f.Host: observation}))
	scheme := runtime.NewScheme()
	g.Expect(core.AddToScheme(scheme)).To(Succeed())
	g.Expect(infra.AddToScheme(scheme)).To(Succeed())
	g.Expect(capi.AddToScheme(scheme)).To(Succeed())
	api := fake.NewClientBuilder().WithScheme(scheme).WithObjects(req, stock,
		config(lease.IPAMName, records(t, map[string]lease.Reservation{f.Host: ipam})),
		config(lease.LedgerName, `{"revision":0,"holds":{}}`)).Build()
	m := lease.Manager{Reader: api, Writer: api, SystemNamespace: system, Authority: simulatedAuthority{}}
	l, err := m.Reserve(t.Context(), p)
	g.Expect(err).NotTo(HaveOccurred())
	a.Endpoint = l.Approval()
	return m, p, observation, stock
}

func TestModeBeforeAllocation(t *testing.T) {
	g := NewWithT(t)
	for _, platform := range []c.Platform{c.Cloud, c.ZSvirt, "unknown"} {
		for _, mode := range []string{"", "firstControlPlane", "unknown", lease.KubeVIP} {
			g.Expect(CheckMode(platform, mode)).To(MatchError(lease.ErrMode))
		}
	}
	g.Expect(CheckMode("unknown", lease.ExternalTCP)).To(MatchError(lease.ErrMode))
	g.Expect(CheckSubmission(t.Context(), lease.Manager{}, nil)).To(MatchError(lease.ErrMode))
}

func TestExplicitTCP(t *testing.T) {
	for _, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
		t.Run(string(platform), func(t *testing.T) {
			g := NewWithT(t)
			ctx := t.Context()
			m, p, o, stock := fixture(t, platform)
			g.Expect(CheckSubmission(ctx, m, p)).To(Succeed())
			for _, change := range []func(*approval.Plan){
				func(v *approval.Plan) { v.Grant.Policy.EndpointMode = lease.KubeVIP },
				func(v *approval.Plan) { v.Request.Endpoint.Mode = lease.KubeVIP },
				func(v *approval.Plan) { v.Approvals.Endpoint.Mode = lease.KubeVIP },
				func(v *approval.Plan) { v.Approvals.Endpoint.SANVerified = false },
				func(v *approval.Plan) { v.Approvals.Endpoint.PassThrough = false },
				func(v *approval.Plan) { v.Approvals.Endpoint.StaticIPAllowed = true },
				func(v *approval.Plan) { v.Approvals.ConnectionID = "other" },
				func(v *approval.Plan) { v.Approvals.Artifact.BuildOutput.FileDigest = "" },
				func(v *approval.Plan) { v.Approvals.Inventory.Images = nil },
				func(v *approval.Plan) { v.Request.Endpoint.Host = "10.20.0.11" },
				func(v *approval.Plan) { v.Request.Network.ID = "another-network" },
				func(v *approval.Plan) { v.Target.UID = "another-request" },
			} {
				bad := *p
				change(&bad)
				g.Expect(CheckSubmission(ctx, m, &bad)).To(HaveOccurred())
			}
			// A fully matching but unqualified VIP request fails before reading
			// anything from the management cluster or the offline cache.
			vip := *p
			vip.Request.Endpoint.Mode, vip.Approvals.Endpoint.Mode, vip.Grant.Policy.EndpointMode = lease.KubeVIP, lease.KubeVIP, lease.KubeVIP
			g.Expect(CheckSubmission(ctx, lease.Manager{}, &vip)).To(MatchError(lease.ErrMode))
			g.Expect(vip.Request.Endpoint.Mode).To(Equal(lease.KubeVIP))

			vars, err := d.Preflight(ctx, p.Request, p.Approvals)
			g.Expect(err).NotTo(HaveOccurred())
			template, err := os.ReadFile("../../../templates/cluster-template.yaml")
			g.Expect(err).NotTo(HaveOccurred())
			render := cloud.Render
			if platform == c.ZSvirt {
				render = zsvirt.Render
			}
			data, err := render(template, vars)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(bytes.Count(data, []byte("\n---\n"))).To(Equal(6))
			g.Expect(string(data)).To(ContainSubstring("endpointPolicy: external"))
			g.Expect(string(data)).To(ContainSubstring("host: " + o.Host))
			g.Expect(string(data)).NotTo(ContainSubstring("kube-vip"))
			_, err = render(nil, vars)
			g.Expect(err).To(HaveOccurred())
			_, err = render(append(template, '\n'), vars)
			g.Expect(err).To(HaveOccurred())
			g.Expect(m.Reader.Get(ctx, client.ObjectKeyFromObject(stock), stock)).To(Succeed())
			o.PublishersAbsent = false
			o.Publisher.RequestUID = "second-owner"
			stock.Data["records.json"] = records(t, map[string]lease.Observation{o.Host: o})
			g.Expect(m.Writer.Update(ctx, stock)).To(Succeed())
			g.Expect(CheckSubmission(ctx, m, p)).To(MatchError(lease.ErrUnavailable))
		})
	}
}
