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

package orchestrator

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/registration"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/workload"
)

func TestEnrollment(t *testing.T) {
	g := NewWithT(t)
	ctx := t.Context()
	l := lease.Lease{Namespace: "tenant", Name: "demo", ReservationRevision: "r1", Binding: lease.Binding{RequestUID: "r"}}
	l.ConnectionID = "site"
	l.Project = "team"
	l.NetworkID = "network"
	l.Platform = c.Cloud
	l.AccountUUID = "account"
	l.ReservationID = "ipam"
	p := &approval.Plan{Target: approval.Target{Key: client.ObjectKey{Namespace: l.Namespace, Name: l.Name}, UID: l.RequestUID}, LogDigest: "digest"}
	p.Report.ValidUntil = time.Now().UTC().Add(time.Hour)
	p.Grant.Policy.ImageID = "image"
	p.Grant.Policy.NetworkID = l.NetworkID
	p.Grant.Binding = webhook.SiteBinding{ConnectionID: l.ConnectionID, PolicyUID: "policy", PolicyGeneration: 1, CredentialResourceVersion: "v"}
	p.Approvals.Principal = "name"
	e := Enrollment{Site: gateway.Site{Scope: l.Target().Key.Scope, AccountUUID: l.AccountUUID}, Owner: webhook.RequestOwner{Principal: "name", ConnectionID: l.ConnectionID, PolicyUID: "policy"}, ImageID: "image", NetworkID: l.NetworkID,
		Permit: registration.Permit{Binding: p.Grant.Binding, ApprovalID: "id", LogDigest: p.LogDigest, ValidUntil: p.Report.ValidUntil, LogValidUntil: p.Report.ValidUntil, Capabilities: c.Allowed, CAPZLogs: true, ProtectedBindings: true, MetadataIsolated: true, DeliveryVerified: true, MaxBootstrapBytes: 4096}}
	raw, err := json.Marshal(e)
	g.Expect(err).NotTo(HaveOccurred())
	cm := &core.ConfigMap{ObjectMeta: meta.ObjectMeta{Namespace: "system", Name: "capz-site-enrollment", UID: "old"}, Data: map[string]string{"enrollment.json": string(raw)}}
	a := Authority{Site: e.Site, API: fake.NewClientBuilder().WithObjects(cm).Build(), Policy: client.ObjectKey{Namespace: "system", Name: "permits"}, EnrollmentUID: cm.UID}
	first, err := a.Resolve(ctx, p, l)
	g.Expect(err).NotTo(HaveOccurred())
	second, err := a.Resolve(ctx, p, l)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(first).To(Equal(second))
	l.ReservationRevision = "r2"
	renewed, err := a.Resolve(ctx, p, l)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(renewed.ApprovalID).NotTo(Equal(first.ApprovalID))
	other := a
	other.EnrollmentUID = "new"
	_, err = other.Resolve(ctx, p, l)
	g.Expect(err).To(HaveOccurred())
	p.Grant.Binding.CredentialResourceVersion = "v2"
	_, err = a.Resolve(ctx, p, l)
	g.Expect(err).To(HaveOccurred())
	p.Grant.Binding = e.Permit.Binding
	p.Approvals.Principal = "changed"
	_, err = a.Resolve(ctx, p, l)
	g.Expect(err).To(HaveOccurred())
}

func TestNoWorkloadRebinding(t *testing.T) {
	g := NewWithT(t)
	ctx := t.Context()
	env := envtest.Environment{UseExistingCluster: new(false)}
	cfg, err := env.Start()
	g.Expect(err).NotTo(HaveOccurred())
	t.Cleanup(func() { g.Expect(env.Stop()).To(Succeed()) })
	api, err := client.New(cfg, client.Options{})
	g.Expect(err).NotTo(HaveOccurred())
	verifyRoles(t, api)
	a := Access{API: api, ProbeNamespace: "default"}
	var b Binding
	b.History.Target.UID = "original"
	b.Lease.RequestUID = b.History.Target.UID
	b.History.ClusterUID = "cluster"
	b.History.InfrastructureUID = "infra"
	pin := workload.AccessPin{ManagementUID: "management", SystemUID: "workload-system", KCPUID: "control", SecretUID: "secret", CA: []byte("ca")}
	g.Expect(a.remember(ctx, b, pin)).To(HaveOccurred())
	b.Plan = &approval.Plan{}
	g.Expect(a.remember(ctx, b, pin)).To(Succeed())
	g.Expect(a.remember(ctx, b, pin)).To(Succeed())
	r := Reader{Site: api, ProbeNamespace: a.ProbeNamespace, Management: delivery.ManagementTarget{SystemUID: pin.ManagementUID}}
	b.History.Objects = map[string]types.UID{"KubeadmControlPlane/demo-cp": pin.KCPUID}
	b.History.Frontend.Host = "192.0.2.7"
	b.History.Frontend.Port = 6443
	req := delivery.AccessRequest{Namespace: "reader-tenant", Name: "demo", ClusterUID: b.History.ClusterUID}
	view, ca, err := r.snapshot(ctx, b.History, req)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(ca).To(Equal(pin.CA))
	g.Expect(view.Source.SecretUID).To(Equal(pin.SecretUID))
	g.Expect(view.Source.Server).To(Equal("https://192.0.2.7:6443"))
	b.History.Objects["KubeadmControlPlane/demo-cp"] = "replaced"
	_, _, err = r.snapshot(ctx, b.History, req)
	g.Expect(err).To(HaveOccurred())
	var buf bytes.Buffer
	audited := false
	r.Audit = func(event delivery.AccessEvent) error { audited = event.Result == "Denied"; return nil }
	g.Expect(r.Download(ctx, req, &buf)).To(HaveOccurred())
	g.Expect(audited).To(BeTrue())
	g.Expect(buf.Len()).To(BeZero())
	pin.SystemUID = "other"
	g.Expect(a.remember(ctx, b, pin)).To(HaveOccurred())
}

func TestMaintenanceWithdrawal(t *testing.T) {
	g := NewWithT(t)
	now := time.Now()
	var h registration.History
	h.Target.UID = "original"
	h.ApprovalID = "published"
	var r gateway.Permit
	r.Target.RequestUID = string(h.Target.UID)
	r.ApprovalID = "maintenance"
	r.ValidUntil = now.Add(time.Minute)
	for _, action := range []gateway.Action{gateway.StopVM, gateway.StartVM, gateway.RemoveTag, gateway.CreateVM, gateway.RetireVM, "unknown"} {
		r.Target.Action = action
		g.Expect(blocksWithdrawal(r, h, now)).To(BeTrue())
		g.Expect(blocksWithdrawal(r, h, r.ValidUntil)).To(BeFalse())
	}
	r.Target.Action = gateway.ReadOriginal
	g.Expect(blocksWithdrawal(r, h, now)).To(BeFalse())
	r.ApprovalID = h.ApprovalID
	g.Expect(blocksWithdrawal(r, h, now)).To(BeTrue())
	r.Target.RequestUID = "different"
	g.Expect(blocksWithdrawal(r, h, now)).To(BeFalse())
}

func TestWorkloadCAPins(t *testing.T) {
	g := NewWithT(t)
	var w Workload
	w.Authority.CA = []byte("abc")
	w.pinCA(w.Authority.CA)
	const hex = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	g.Expect(w.Monitor.Target.CASHA256).To(Equal(hex))
	g.Expect(w.Network.CASHA256).To(Equal("sha256:" + hex))
	g.Expect(w.sameCA()).To(BeTrue())
	w.Monitor.Target.CASHA256 = w.Network.CASHA256
	g.Expect(w.sameCA()).To(BeFalse())
	w.pinCA([]byte("another root"))
	g.Expect(w.sameCA()).To(BeFalse())
}
