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

package gateway

import (
	"testing"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

func TestBoundEvidence(t *testing.T) {
	for _, site := range []c.Platform{c.Cloud, c.ZSvirt} {
		f := startFixture(t, site)
		cm := &core.ConfigMap{ObjectMeta: meta.ObjectMeta{Namespace: "site", Name: EvidenceName, UID: "claim-pin"}}
		api := fake.NewClientBuilder().WithObjects(cm).Build()
		p := Platform{EvidenceUID: cm.UID, API: api}
		p.Access.Registration.Credential.Namespace = cm.Namespace
		ctx := t.Context()
		auth := permit(f.auth, command(f.auth))
		original := auth.Target.Create
		create := Result{Outcome: c.Completed, TaskID: id(82)}
		data := issued{tag: id(10), root: id(11)}
		if p.remember(ctx, auth, create, data) != nil || p.remember(ctx, auth, create, data) == nil {
			t.Fatal("lost original fence")
		}
		auth.Target.Action, auth.Target.OperationID = StopVM, id(76)
		stop := auth.Target
		if p.remember(ctx, auth, Result{Outcome: c.Accepted, TaskID: id(76)}, issued{}) != nil {
			t.Fatal("stop")
		}
		auth.Target.Action, auth.Target.ReadOf = ReadOriginal, StopVM
		live := &c.Instance{Binding: original.Binding, Protected: true, State: c.Present}
		observed := Result{Outcome: c.Completed, Instance: live}
		if p.remember(ctx, auth, observed, issued{}) != nil {
			t.Fatal("readback")
		}
		auth.Target.OperationID = id(77)
		if p.remember(ctx, auth, observed, issued{}) == nil {
			t.Fatal("foreign stop")
		}
		auth.Target.ReadOf, auth.Target.RootUUID, auth.Target.OperationID = RetireVM, data.root, "retire-"+original.ID
		v := &c.RecycleTarget{Binding: original.Binding, ImageID: auth.ImageID, RootVolumeUUID: id(31), State: c.InRecycleBin}
		if p.remember(ctx, auth, Result{Outcome: c.Completed, Recycle: v}, issued{}) == nil {
			t.Fatal("foreign disk")
		}
		v.RootVolumeUUID = data.root
		if p.remember(ctx, auth, Result{Outcome: c.Completed, Recycle: v}, issued{}) != nil {
			t.Fatal("disk read")
		}
		values, e := ReadEvidence(ctx, api, client.ObjectKeyFromObject(cm), cm.UID)
		if e != nil || len(values) != 1 {
			t.Fatal("evidence")
		}
		got := values[0]
		if got.Create != original || got.TaskID != create.TaskID || got.TagUUID != data.tag || got.Recycle == nil || *got.Recycle != *v || !got.Stop.Completed || got.Stop.Target != stop || got.Stop.TaskID != id(76) || !got.Stop.SessionRevoked || got.Stop.PowerState != "Stopped" || got.Stop.ObservedAt.IsZero() {
			t.Fatal("evidence mismatch")
		}
		if _, e = ReadEvidence(ctx, api, client.ObjectKeyFromObject(cm), "replacement"); e == nil {
			t.Fatal("rebound evidence")
		}
	}
}

func TestCatalogDigest(t *testing.T) {
	q := cloud.CatalogQuery{Offerings: []string{id(10), id(11)}, VirtualBytes: 44}
	d := CatalogDigest(q)
	q.Offerings[1] = id(12)
	if d == CatalogDigest(q) {
		t.Fatal("worker offering not pinned")
	}
	r := Result{Outcome: c.Completed, CatalogSHA256: d}
	if !r.recycleMatches(Target{Action: ResolveCatalog}) || r.recycleMatches(Target{Action: CreateVM}) {
		t.Fatal("mixed catalog")
	}
}

func TestLateReceiptOnlyCompletesPinnedIssuance(t *testing.T) {
	f := startFixture(t, c.ZSvirt)
	auth := permit(f.auth, command(f.auth))
	auth.MachineInfrastructureUID = id(9)
	proof := issued{staging: true, digest: [32]byte{5}}
	cm := &core.ConfigMap{ObjectMeta: meta.ObjectMeta{Namespace: "site", Name: EvidenceName, UID: "pin"}}
	api := fake.NewClientBuilder().WithObjects(cm).Build()
	p := Platform{EvidenceUID: cm.UID, API: api}
	p.Access.Registration.Credential.Namespace = cm.Namespace
	job := auth.Target.Create.ID
	stage := Result{Outcome: c.Unknown, TaskID: job}
	if p.remember(t.Context(), auth, stage, proof) != nil || p.remember(t.Context(), auth, stage, proof) == nil {
		t.Fatal("claim repeated")
	}
	auth.Target.Action, auth.Target.ReadOf, auth.Target.TaskID = ReadOriginal, CreateVM, job
	proof.tag, proof.root, proof.staging = id(31), id(32), false
	result := Result{Outcome: c.Completed, TaskID: job}
	bad := proof
	bad.digest[0]++
	if p.remember(t.Context(), auth, result, bad) == nil {
		t.Fatal("changed delivery")
	}
	if p.remember(t.Context(), auth, result, proof) != nil {
		t.Fatal("job lost")
	}
	rows, e := ReadEvidence(t.Context(), api, client.ObjectKeyFromObject(cm), cm.UID)
	if e != nil || len(rows) != 1 || rows[0].Outcome != c.Completed || rows[0].TagUUID != proof.tag || rows[0].RootUUID != proof.root || rows[0].MachineInfrastructureUID != auth.MachineInfrastructureUID {
		t.Fatal("lost lineage")
	}
}

func TestPendingCloudEvidenceRecoversOnlyOriginalVM(t *testing.T) {
	f := startFixture(t, c.Cloud)
	create := permit(f.auth, command(f.auth))
	create.MachineInfrastructureUID = id(9)
	cm := &core.ConfigMap{ObjectMeta: meta.ObjectMeta{Namespace: siteNS, Name: EvidenceName, UID: "cloud-evidence"}}
	api := fake.NewClientBuilder().WithObjects(cm).Build()
	p := Platform{EvidenceUID: cm.UID, API: api}
	p.Access.Registration.Credential.Namespace = cm.Namespace
	ctx := t.Context()
	proof := issued{staging: true, digest: [32]byte{5}}
	if p.remember(ctx, create, Result{Outcome: c.Unknown}, proof) != nil {
		t.Fatal("missing initial claim")
	}
	proof.staging = false
	job := id(82)
	if p.remember(ctx, create, Result{Outcome: c.Accepted, TaskID: job}, proof) != nil {
		t.Fatal("lost submission")
	}
	rows, err := ReadEvidence(ctx, api, client.ObjectKeyFromObject(cm), cm.UID)
	if err != nil || len(rows) != 1 || !rows[0].PendingCreate(create, job) || rows[0].PendingCreate(create, id(83)) {
		t.Fatal("task mismatch")
	}
	read := create
	read.Target.Action, read.Target.ReadOf = ReadOriginal, CreateVM
	proof.tag, proof.root = id(31), id(32)
	vm := &c.Instance{Binding: create.Target.Create.Binding, State: c.Present}
	result := Result{Outcome: c.Completed, Instance: vm}
	if p.remember(ctx, read, result, proof) == nil {
		t.Fatal("unprotected VM promoted")
	}
	vm.Protected = true
	if p.remember(ctx, read, result, proof) != nil {
		t.Fatal("could not recover original")
	}
	rows, err = ReadEvidence(ctx, api, client.ObjectKeyFromObject(cm), cm.UID)
	if err != nil || len(rows) != 1 || rows[0].Outcome != c.Completed || rows[0].TaskID != job || rows[0].RootUUID != proof.root || rows[0].TagUUID != proof.tag || rows[0].PendingCreate(create, job) {
		t.Fatal("lost original task, root or tag")
	}
}
