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
	"context"
	"encoding/json"
	"reflect"
	"time"

	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	strict "sigs.k8s.io/json"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

const EvidenceName = "capz-member-evidence"

// Evidence is a non-secret original receipt written only by the site Gateway.
// NIC observations are additive. Neither task success nor a new observation
// can replace the original binding, task number, NIC or address.
type Evidence struct {
	MachineInfrastructureUID, PoolUID string
	Retirement                        *vm.RetireClaim
	TagDigest                         [32]byte
	Recycle                           *c.RecycleTarget
	TagUUID, RootUUID                 string
	Stop, Start                       PowerEvidence
	Site                              Site
	RequestUID, InfrastructureUID     string
	Create                            c.Operation
	NetworkID, ImageID, TaskID        string
	Outcome                           c.Outcome
	Inventory                         *Inventory
	ObservedAt                        time.Time
}

// PendingCreate matches the protected initial receipt, including the Cloud
// task number which cannot be queried from a different platform session.
func (e Evidence) PendingCreate(p Permit, task string) bool {
	t := p.Target
	return t.Action == CreateVM && e.Outcome == c.Accepted && valid(compact, task) && e.TaskID == task &&
		e.Create == t.Create && e.Site == p.Site && e.RequestUID == t.RequestUID && e.InfrastructureUID == t.InfrastructureUID &&
		e.MachineInfrastructureUID == p.MachineInfrastructureUID && e.PoolUID == p.PoolUID && e.ImageID == p.ImageID && e.NetworkID == p.NetworkID &&
		e.TagDigest != ([32]byte{}) && e.Retirement == nil && e.Recycle == nil
}

func readEvidence(ctx context.Context, api client.Reader, key client.ObjectKey, uid types.UID) (*core.ConfigMap, error) {
	var cm core.ConfigMap
	if api == nil || uid == "" || key.Namespace == "" || key.Name != EvidenceName || api.Get(ctx, key, &cm) != nil || cm.UID != uid || cm.DeletionTimestamp != nil || cm.ResourceVersion == "" {
		return nil, ErrDenied
	}
	return &cm, nil
}

func ReadEvidence(ctx context.Context, api client.Reader, key client.ObjectKey, uid types.UID) ([]Evidence, error) {
	cm, err := readEvidence(ctx, api, key, uid)
	if err != nil {
		return nil, err
	}
	var result []Evidence
	for name, raw := range cm.Data {
		var item Evidence
		if unknown, e := strict.UnmarshalStrict([]byte(raw), &item); e != nil || len(unknown) != 0 || !valid(compact, item.Create.ID) || name != item.Create.ID {
			return nil, ErrDenied
		}
		result = append(result, item)
	}
	return result, nil
}

func mergeProof(raw string, p Permit, r Result, metadata issued) (Evidence, error) {
	t := p.Target
	v := Evidence{MachineInfrastructureUID: p.MachineInfrastructureUID, PoolUID: p.PoolUID, Site: p.Site, Create: t.Create, RequestUID: t.RequestUID, InfrastructureUID: t.InfrastructureUID, NetworkID: p.NetworkID, ImageID: p.ImageID, TaskID: r.TaskID, Outcome: r.Outcome}
	if raw == "" {
		if t.Action != CreateVM || !metadata.staging && (v.Outcome != c.Completed && v.TaskID == "") {
			return Evidence{}, ErrDenied
		}
		v.TagUUID, v.RootUUID, v.TagDigest = metadata.tag, metadata.root, metadata.digest
		return v, nil
	}
	var old Evidence
	if extra, e := strict.UnmarshalStrict([]byte(raw), &old); e != nil || len(extra) > 0 || old.Create != t.Create || old.RequestUID != v.RequestUID || old.InfrastructureUID != v.InfrastructureUID || old.Site != v.Site || old.ImageID != v.ImageID || old.NetworkID != v.NetworkID {
		return Evidence{}, ErrDenied
	}
	return advanceProof(old, p, r, metadata)
}
func advanceProof(old Evidence, p Permit, r Result, metadata issued) (Evidence, error) {
	t := p.Target
	if t.Action == CreateVM {
		if metadata.staging || old.Outcome != c.Unknown || old.TagDigest == ([32]byte{}) || metadata.digest != old.TagDigest || old.MachineInfrastructureUID != p.MachineInfrastructureUID || old.PoolUID != p.PoolUID {
			return Evidence{}, ErrDenied
		}
		old.TagUUID, old.RootUUID, old.Outcome, old.TaskID = metadata.tag, metadata.root, r.Outcome, r.TaskID
		return old, nil
	}
	if t.Action == RetireVM {
		if old.Retirement != nil || old.RootUUID == "" || t.RootUUID != old.RootUUID || t.OperationID != vm.RetireOperation(old.Create).ID || r.Outcome == c.Rejected {
			return Evidence{}, ErrDenied
		}
		old.Retirement = &vm.RetireClaim{Operation: vm.RetireOperation(old.Create), RootVolumeUUID: t.RootUUID}
		return old, nil
	}
	if power(t) {
		return powerProof(old, t, r)
	}
	if metadata.digest != ([32]byte{}) {
		if !canRecover(old, p, r) || metadata.digest != old.TagDigest || (old.TagUUID != "" && old.TagUUID != metadata.tag) || (old.RootUUID != "" && old.RootUUID != metadata.root) {
			return Evidence{}, ErrDenied
		}
		old.TagUUID, old.RootUUID, old.Outcome = metadata.tag, metadata.root, c.Completed
		return old, nil
	}
	return applyRead(old, t, r)
}

func applyRead(old Evidence, t Target, r Result) (Evidence, error) {
	if r.Recycle != nil {
		v := r.Recycle
		if old.RootUUID == "" || v.RootVolumeUUID != old.RootUUID || t.RootUUID != old.RootUUID || v.ImageID != old.ImageID || v.Binding != old.Create.Binding ||
			t.ReadOf != RetireVM || t.Action != ReadOriginal || t.TaskID != "" || (old.Recycle != nil && old.Recycle.State == c.InRecycleBin && v.State != c.InRecycleBin) {
			return Evidence{}, ErrDenied
		}
		old.Recycle = v
		old.ObservedAt = time.Now().UTC()
		return old, nil
	}
	if old.TaskID != t.TaskID {
		return Evidence{}, ErrDenied
	}
	if r.Inventory != nil {
		if old.Outcome != c.Completed || r.Inventory.Member.Binding != old.Create.Binding || (old.Inventory != nil && !reflect.DeepEqual(old.Inventory, r.Inventory)) {
			return Evidence{}, ErrDenied
		}
		old.Inventory = r.Inventory
		old.ObservedAt = time.Now().UTC()
	} else if t.Action == ReadOriginal && t.ReadOf == CreateVM && r.Outcome == c.Completed && t.TaskID != "" && r.TaskID == old.TaskID {
		old.Outcome = c.Completed
	} else {
		return Evidence{}, ErrDenied
	}
	return old, nil
}

func (p Platform) remember(ctx context.Context, permit Permit, r Result, metadata issued) error {
	t := permit.Target
	create := t.Action == CreateVM && (r.Outcome == c.Completed || r.TaskID != "")
	task := t.Action == ReadOriginal && t.ReadOf == CreateVM && t.TaskID != "" && r.Outcome == c.Completed
	if p.EvidenceUID == "" || (t.Action != RetireVM && !create && !task && metadata.digest == ([32]byte{}) && r.Inventory == nil && r.Recycle == nil && !power(t)) {
		return nil
	}
	api, ok := p.API.(client.Client)
	if !ok {
		return ErrDenied
	}
	key := client.ObjectKey{Namespace: p.Access.Registration.Credential.Namespace, Name: EvidenceName}
	// Persist an already executed operation even after a lost response or
	// permit rotation. This context has no authority for a platform request.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		cm, err := readEvidence(ctx, api, key, p.EvidenceUID)
		if err != nil {
			return ErrDenied
		}
		item, e := mergeProof(cm.Data[t.Create.ID], permit, r, metadata)
		if e != nil {
			return ErrDenied
		}
		raw, e := json.Marshal(item)
		if e != nil {
			return ErrDenied
		}
		if cm.Data[t.Create.ID] == string(raw) {
			return nil
		}
		base := cm.DeepCopy()
		if cm.Data == nil {
			cm.Data = map[string]string{}
		}
		cm.Data[t.Create.ID] = string(raw)
		return api.Patch(ctx, cm, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{}))
	})
}

type issued struct {
	staging   bool
	tag, root string
	digest    [32]byte
}

// Recover only against an independently retained commitment. A Cloud
// original lookup is the SDK's supported detached create confirmation.
// ZSvirt also requires the exact successful job or its previous receipt.
func canRecover(e Evidence, p Permit, r Result) bool {
	t := p.Target
	if t.Action != ReadOriginal || t.ReadOf != CreateVM || r.Outcome != c.Completed || e.Create != t.Create || e.Site != p.Site || e.RequestUID != t.RequestUID || e.InfrastructureUID != t.InfrastructureUID || e.ImageID != p.ImageID || e.NetworkID != p.NetworkID || e.TagDigest == ([32]byte{}) || (e.TagUUID != "" && e.RootUUID != "") {
		return false
	}
	if t.TaskID != "" {
		return t.TaskID == e.TaskID && r.TaskID == e.TaskID && (p.Site.Scope.Platform == c.Cloud || t.TaskID == t.Create.ID)
	}
	i := r.Instance
	return i != nil && i.State == c.Present && i.Binding == e.Create.Binding && i.Protected && (e.Outcome == c.Completed || p.Site.Scope.Platform == c.Cloud)
}

func (p Platform) recordIssuance(ctx context.Context, api c.Compute, permit Permit, q Command, r Result) issued {
	var proof issued
	svc, ok := api.(interface {
		GatewayDigest([]byte) [32]byte
		GatewayIssued(context.Context, vm.Delivery, [32]byte) string
	})
	if !ok {
		return proof
	}
	if q.Target.Action == CreateVM {
		proof.digest = svc.GatewayDigest(q.Bootstrap)
		if r.Outcome != c.Completed {
			return proof
		}
	} else if q.Target.Action == ReadOriginal && q.Target.ReadOf == CreateVM && r.Outcome == c.Completed {
		key := client.ObjectKey{Namespace: p.Access.Registration.Credential.Namespace, Name: EvidenceName}
		rows, err := ReadEvidence(ctx, p.API, key, p.EvidenceUID)
		if err != nil {
			return proof
		}
		for _, e := range rows {
			if canRecover(e, permit, r) {
				proof.digest = e.TagDigest
				break
			}
		}
	}
	if proof.digest == ([32]byte{}) {
		return proof
	}
	d := vm.Delivery{Create: q.Target.Create, ImageID: permit.ImageID, NetworkID: permit.NetworkID}
	proof.tag = svc.GatewayIssued(ctx, d, proof.digest)
	if inspect, ok := api.(c.Recycler); ok {
		v, r := inspect.InspectRetirement(ctx, d.Create.Binding)
		if r == c.NoFailure && v.State == c.Present && v.Binding == d.Create.Binding && v.ImageID == d.ImageID && valid(compact, v.RootVolumeUUID) && v.RootVolumeUUID != d.Create.Binding.VMUUID {
			proof.root = v.RootVolumeUUID
		}
	}
	return proof
}

// PowerEvidence requires a separate fresh inventory read after the exact
// command. This function is called only after authenticated session exit.
type PowerEvidence struct {
	Target                    Target
	TaskID, PowerState        string
	Completed, SessionRevoked bool
	ObservedAt                time.Time
}

func power(t Target) bool {
	return t.Action == StopVM || t.Action == StartVM || t.Action == ReadOriginal && (t.ReadOf == StopVM || t.ReadOf == StartVM)
}

func powerProof(v Evidence, t Target, r Result) (Evidence, error) {
	if v.Outcome != c.Completed {
		return Evidence{}, ErrDenied
	}
	original := t
	read := t.Action == ReadOriginal
	if read {
		original.Action, original.ReadOf = t.ReadOf, ""
	}
	proof := &v.Stop
	if original.Action == StartVM {
		proof = &v.Start
	}
	if !read {
		if r.PowerPending || proof.Target != (Target{}) || (r.Outcome != c.Completed && r.Outcome != c.Accepted) || (r.Outcome == c.Accepted && r.TaskID == "") || (v.Site.Scope.Platform == c.ZSvirt && r.TaskID != "" && r.TaskID != t.OperationID) {
			return Evidence{}, ErrDenied
		}
		*proof = PowerEvidence{Target: t, TaskID: r.TaskID, SessionRevoked: true}
		return v, nil
	}
	i := r.Instance
	if proof.Target != original || !proof.SessionRevoked {
		return Evidence{}, ErrDenied
	}
	// A scoped read can succeed before the original command takes effect.
	// Keep the original claim and task, never manufacture or regress a receipt.
	if !proof.Completed && r == (Result{PowerPending: true}) {
		return v, nil
	}
	if i == nil || r != (Result{Outcome: c.Completed, Instance: i}) || !i.Protected || i.Binding != v.Create.Binding || i.State != c.Present {
		return Evidence{}, ErrDenied
	}
	if i.Running != (original.Action == StartVM) {
		if proof.Completed {
			return Evidence{}, ErrDenied
		}
		return v, nil
	}
	proof.PowerState = "Stopped"
	if i.Running {
		proof.PowerState = "Running"
	}
	proof.Completed = true
	proof.ObservedAt = time.Now().UTC()
	return v, nil
}
