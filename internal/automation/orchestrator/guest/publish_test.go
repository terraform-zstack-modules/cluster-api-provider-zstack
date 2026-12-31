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

package guest

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	nv "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/nodeverify"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/guest/policy"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
)

type windowReader struct {
	client.Client
	reads int
}

func (r *windowReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	r.reads++
	return r.Client.Get(ctx, key, obj, opts...)
}

func TestGrantUsesOneCurrentWindow(t *testing.T) {
	b := lease.Binding{RequestUID: "window-request", ClusterUID: "cluster", InfrastructureUID: "infra"}
	scope := c.Scope{Platform: c.Cloud, Namespace: "tenant", ConnectionID: "window-connection", Project: "project"}
	op := c.Operation{ID: strings.Repeat("a", 32), Action: c.Create, Binding: c.Binding{Scope: scope, VMUUID: strings.Repeat("b", 32), ClusterUID: string(b.ClusterUID), MachineUID: "window-machine"}}
	now := time.Now().UTC()
	a := policy.Approval{Binding: b, Scope: scope, ApprovalID: strings.Repeat("c", 32), Opens: now.Add(-time.Minute), Closes: now.Add(time.Hour), ValidUntil: now.Add(time.Hour), AllowRead: true, AllowRemove: true}
	cm := &core.ConfigMap{ObjectMeta: meta.ObjectMeta{Name: policy.EvidenceName, Namespace: "protected", UID: "window-id", ResourceVersion: "1"}}
	set := func() {
		raw, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		cm.Data = map[string]string{"approval." + string(b.RequestUID): string(raw)}
	}
	set()
	api := &windowReader{Client: fake.NewClientBuilder().WithObjects(cm).Build()}
	f := frame{Controller: Controller{Namespace: cm.Namespace, GuestEvidenceUID: cm.UID, API: api}, w: &cluster{system: "system"}, p: &approval.Plan{}}
	f.l.Binding = b
	f.e.Create = op
	f.h.Until = now.Add(time.Minute)
	grant, window, err := f.issueGrant(t.Context(), nv.ObserverPod{}, f.e)
	if err != nil || api.reads != 1 || !window.AllowRemove || window.ApprovalID != a.ApprovalID || !grant.ValidUntil.Equal(f.h.Until) {
		t.Fatal("grant must use one current, independently bounded approval")
	}
	a.AllowRead = false
	set()
	if err := api.Update(t.Context(), cm); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.issueGrant(t.Context(), nv.ObserverPod{}, f.e); err == nil || api.reads != 2 {
		t.Fatal("revoked approval reused across calls")
	}
}

type receiptReader struct {
	client.Client
	lists int
}

func (r *receiptReader) List(context.Context, client.ObjectList, ...client.ListOption) error {
	r.lists++
	return errDenied
}

func TestRejectStaleReceiptBeforeLookup(t *testing.T) {
	r := &receiptReader{}
	controller := Controller{API: r}
	var pair reg.CleanupFiles
	pair.Grant.Ref.MachineInfrastructureUID = "receipt-machine"
	now := time.Now()
	pair.Grant.ValidUntil = now.Add(time.Minute)
	for _, end := range []time.Time{now, now.Add(2 * time.Minute)} {
		pair.Guest.ValidUntil = end
		if controller.Confirm(t.Context(), pair) || r.lists != 0 {
			t.Fatal("stale or out-of-grant receipt reached machine discovery")
		}
	}
	pair.Guest.ValidUntil = now.Add(10 * time.Second)
	if controller.Confirm(t.Context(), pair) || r.lists != 1 {
		t.Fatal("a fresh timestamp must still require live discovery")
	}
}
