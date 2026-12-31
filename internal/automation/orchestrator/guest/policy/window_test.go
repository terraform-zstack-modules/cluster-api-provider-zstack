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

package policy

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

func TestWindowScope(t *testing.T) {
	for _, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
		b := lease.Binding{RequestUID: "request", ClusterUID: "cluster", InfrastructureUID: "infra"}
		scope := c.Scope{Platform: platform, Namespace: "tenant", ConnectionID: "one", Project: "project"}
		op := c.Operation{ID: strings.Repeat("a", 32), Action: c.Create, Binding: c.Binding{Scope: scope, VMUUID: strings.Repeat("b", 32), ClusterUID: string(b.ClusterUID), MachineUID: "machine"}}
		a := Approval{Binding: b, Scope: scope, ApprovalID: strings.Repeat("c", 32), Opens: time.Now().Add(-time.Minute), Closes: time.Now().Add(time.Hour), ValidUntil: time.Now().Add(time.Hour), AllowRead: true}
		read := func(a Approval, op c.Operation, uid string) (Window, error) {
			raw, err := json.Marshal(a)
			if err != nil {
				t.Fatal(err)
			}
			cm := &core.ConfigMap{ObjectMeta: meta.ObjectMeta{Name: EvidenceName, Namespace: "protected", UID: "original", ResourceVersion: "1"}, Data: map[string]string{"approval.request": string(raw)}}
			api := fake.NewClientBuilder().WithObjects(cm).Build()
			return (Subject{}).ReadWindow(t.Context(), api, client.ObjectKeyFromObject(cm), types.UID(uid), b, op)
		}
		siteWindow(t, a, b, op)
		w, err := read(a, op, "original")
		if err != nil || w.StopID == w.StartID || w.RemoveID == w.StopID || w.RemoveID == w.StartID || w.AllowStopStart || w.AllowCancel {
			t.Fatal("delegated writes")
		}
		other := op
		other.ID = strings.Repeat("d", 32)
		next, err := read(a, other, "original")
		if err != nil || w.StopID == next.StopID || w.RemoveID == next.RemoveID || w.StartID == next.StartID {
			t.Fatal("reused operation IDs")
		}
		if _, err = read(a, op, "replacement"); err == nil {
			t.Fatal("replaced authority")
		}
		for _, change := range []func(*Approval){
			func(x *Approval) { x.Binding.InfrastructureUID = "other" },
			func(x *Approval) { x.Scope.ConnectionID = "other" },
			func(x *Approval) { x.ValidUntil = time.Now().Add(-time.Second) },
			func(x *Approval) { x.Opens = x.Closes },
			func(x *Approval) { x.AllowRead = false },
			func(x *Approval) { x.ApprovalID = op.ID },
		} {
			bad := a
			change(&bad)
			if _, err = read(bad, op, "original"); err == nil {
				t.Fatal("accepted stale or foreign approval")
			}
		}
	}
}

func siteWindow(t *testing.T, a Approval, b lease.Binding, op c.Operation) {
	t.Helper()
	var s Subject
	s.Owner.Principal, s.Owner.PrincipalUID = "alice", "uid"
	s.Owner.PolicyUID, s.Binding.PolicyUID = "policy", "policy"
	s.Owner.ConnectionID, s.Binding.ConnectionID = a.Scope.ConnectionID, a.Scope.ConnectionID
	s.Binding.PolicyGeneration, s.Binding.CredentialResourceVersion = 1, "rev"
	a.Binding = lease.Binding{}
	raw, err := json.Marshal(SiteApproval{Subject: s, Window: a})
	if err != nil {
		t.Fatal(err)
	}
	cm := &core.ConfigMap{ObjectMeta: meta.ObjectMeta{Name: EvidenceName, Namespace: "protected", UID: "site", ResourceVersion: "1"}, Data: map[string]string{"site.json": string(raw)}}
	read := func(subject Subject, binding lease.Binding) (Window, error) {
		api := fake.NewClientBuilder().WithObjects(cm).Build()
		return subject.ReadWindow(t.Context(), api, client.ObjectKeyFromObject(cm), cm.UID, binding, op)
	}
	w, err := read(s, b)
	if err != nil || w.Binding != b || w.ApprovalID == a.ApprovalID || w.AllowStopStart {
		t.Fatal("site approval")
	}
	other := b
	other.InfrastructureUID = "replacement"
	next, err := read(s, other)
	if err != nil || next.ApprovalID == w.ApprovalID || next.StopID == w.StopID {
		t.Fatal("reused site approval")
	}
	stale := s
	stale.Binding.PolicyGeneration++
	if _, err = read(stale, b); err == nil {
		t.Fatal("stale policy")
	}
	cm.Data["approval."+string(b.RequestUID)] = "{}"
	if _, err = read(s, b); err == nil {
		t.Fatal("ignored explicit denial")
	}
}
