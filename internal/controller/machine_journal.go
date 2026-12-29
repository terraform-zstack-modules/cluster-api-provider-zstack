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

package controller

import (
	"context"
	"encoding/json"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

// One journal per reconciliation. Parent generations fence edits made during
// an authorization check or a slow lookup. The machine's own resourceVersion
// advances independently on every journal transition and status patch.
type machineJournal struct {
	target   identity.BindingTarget
	store    identity.BindingStore
	parents  machineParents
	expected vm.CreateRecord
}

func (j *machineJournal) current(ctx context.Context) (*infrav1.ZStackMachine, error) {
	// Read rechecks ownership, binding and registration. Fence relevant
	// parent edits separately, ignoring routine CAPI status-only events.
	op, err := j.store.Read(ctx, j.target)
	if err != nil || op != j.expected.Intent.Operation {
		return nil, vm.ErrCreateInput
	}
	p := &j.parents
	for _, before := range []client.Object{&p.owner, &p.machine, &p.infra} {
		current := before.DeepCopyObject().(client.Object)
		if j.store.Reader.Get(ctx, client.ObjectKeyFromObject(before), current) != nil || !parentMatches(before, current) ||
			current.GetUID() != before.GetUID() || clusterPaused(current) || current.GetDeletionTimestamp() != nil {
			return nil, vm.ErrCreateConflict
		}
	}
	obj := &infrav1.ZStackMachine{}
	if j.store.Reader.Get(ctx, j.target.Key, obj) != nil || obj.UID != j.target.InfrastructureUID || obj.DeletionTimestamp != nil || clusterPaused(obj) ||
		obj.Spec.MachineParameters != j.expected.Parameters || obj.ResourceVersion == "" {
		return nil, vm.ErrCreateInput
	}
	owner := metav1.GetControllerOf(obj)
	if owner == nil || owner.UID != p.machine.UID || owner.Name != p.machine.Name || owner.APIVersion != clusterv1.GroupVersion.String() || owner.Kind != machineKind {
		return nil, vm.ErrCreateInput
	}
	return obj, nil
}

func parentMatches(before, current client.Object) bool {
	if current.GetGeneration() != before.GetGeneration() {
		return false
	}
	switch current.(type) {
	case *clusterv1.Machine:
		_, control := current.GetLabels()[clusterv1.MachineControlPlaneLabel]
		_, wasControl := before.GetLabels()[clusterv1.MachineControlPlaneLabel]
		return control == wasControl
	case *infrav1.ZStackCluster:
		// Endpoint binding, observed readiness and finalizer are also significant.
		return current.GetResourceVersion() == before.GetResourceVersion()
	}
	return true
}

func encodeRecord(record vm.CreateRecord) (string, error) {
	record.Revision = ""
	data, err := json.Marshal(record)
	return string(data), err
}

func decodeRecord(obj *infrav1.ZStackMachine) (vm.CreateRecord, error) {
	var record vm.CreateRecord
	raw := obj.Annotations[infrav1.CreateJournalAnnotation]
	if !controllerutil.ContainsFinalizer(obj, infrav1.MachineFinalizer) || obj.Annotations[infrav1.InstanceBindingAnnotation] == "" ||
		json.Unmarshal([]byte(raw), &record) != nil || record.State < vm.Prepared || record.State > vm.Rejected {
		return record, vm.ErrCreateRecord
	}
	canonical, err := encodeRecord(record)
	// Older claims do not identify a delivery. They remain readable but
	// cannot authorize cleanup of any current Secret revision.
	if record.Delivery != (vm.DeliveryVersion{}) && (record.State != vm.Claimed || !record.Delivery.Valid()) {
		return record, vm.ErrCreateRecord
	}
	if err != nil || canonical != raw {
		return record, vm.ErrCreateRecord
	}
	record.Revision = obj.ResourceVersion
	return record, nil
}

// A single object patch joins Prepared with the deletion fence. Missing only
// one of the pair indicates damage, never authority to replay a submission.
func (j *machineJournal) ensure(ctx context.Context) error {
	obj, err := j.current(ctx)
	if err != nil {
		return err
	}
	if _, exists := obj.Annotations[infrav1.CreateJournalAnnotation]; exists {
		return nil
	}
	if controllerutil.ContainsFinalizer(obj, infrav1.MachineFinalizer) || obj.Spec.ProviderID != "" || obj.Status.VMUUID != "" ||
		obj.Status.Operation != nil || obj.Status.Initialization.Provisioned != nil {
		return vm.ErrCreateRecord
	}
	_, err = j.write(ctx, obj, j.expected)
	return err
}

func (j *machineJournal) write(ctx context.Context, obj *infrav1.ZStackMachine, record vm.CreateRecord) (string, error) {
	raw, err := encodeRecord(record)
	if err != nil {
		return "", vm.ErrCreateRecord
	}
	patch := client.MergeFromWithOptions(obj.DeepCopy(), client.MergeFromWithOptimisticLock{})
	controllerutil.AddFinalizer(obj, infrav1.MachineFinalizer)
	obj.Annotations[infrav1.CreateJournalAnnotation] = raw
	if err = j.store.Writer.Patch(ctx, obj, patch); err != nil {
		return "", vm.ErrCreateConflict
	}
	return obj.ResourceVersion, nil
}

func (j *machineJournal) read(ctx context.Context) (*infrav1.ZStackMachine, vm.CreateRecord, error) {
	obj, err := j.current(ctx)
	if err != nil {
		return nil, vm.CreateRecord{}, err
	}
	record, err := decodeRecord(obj)
	want := j.expected
	want.State, want.Revision, want.Delivery = record.State, record.Revision, record.Delivery
	if err != nil || record != want {
		return nil, vm.CreateRecord{}, vm.ErrCreateInput
	}
	return obj, record, nil
}

func (j *machineJournal) Load(ctx context.Context, t identity.BindingTarget) (vm.CreateRecord, error) {
	if t != j.target {
		return vm.CreateRecord{}, vm.ErrCreateInput
	}
	_, record, err := j.read(ctx)
	return record, err
}

func (j *machineJournal) CompareAndSwap(ctx context.Context, t identity.BindingTarget, before vm.CreateRecord, next vm.CreateState, delivery vm.DeliveryVersion) (string, error) {
	claim := (before.State == vm.Prepared || before.State == vm.Rejected) && next == vm.Claimed
	reject := before.State == vm.Claimed && next == vm.Rejected
	if t != j.target || (!claim && !reject) {
		return "", vm.ErrCreateInput
	}
	obj, current, err := j.read(ctx)
	if err != nil || current != before {
		return "", vm.ErrCreateConflict
	}
	current.State, current.Delivery = next, delivery
	return j.write(ctx, obj, current)
}

// FirstCreate supplies managed endpoint checks with the unique durable
// first-control-plane intent. No intent is normal before the first Machine.
// This path runs inside a session and must never acquire another session.
func FirstCreate(ctx context.Context, reader client.Reader, key network.Key, host string) (c.Operation, error) {
	var list infrav1.ZStackMachineList
	if reader == nil || key.Scope.Namespace == "" || host == "" || reader.List(ctx, &list, client.InNamespace(key.Scope.Namespace)) != nil {
		return c.Operation{}, vm.ErrCreateRecord
	}
	var first c.Operation
	for i := range list.Items {
		obj := &list.Items[i]
		// A foreign finalizer may retain an already released machine.
		if obj.DeletionTimestamp != nil && !controllerutil.ContainsFinalizer(obj, infrav1.MachineFinalizer) {
			continue
		}
		if _, found := obj.Annotations[infrav1.CreateJournalAnnotation]; !found {
			continue
		}
		record, err := decodeRecord(obj)
		if err != nil {
			return c.Operation{}, err
		}
		op := record.Intent.Operation
		if op.Binding.ClusterUID != key.ClusterUID || record.Intent.FixedIP == "" {
			continue
		}
		owner := metav1.GetControllerOf(obj)
		if first != (c.Operation{}) || op.Check(key.Scope, c.Create) != c.NoFailure || record.Intent.FixedIP != host ||
			record.Parameters.NetworkID != key.NetworkID || owner == nil || owner.Kind != machineKind || owner.APIVersion != clusterv1.GroupVersion.String() ||
			string(owner.UID) != op.Binding.MachineUID {
			return c.Operation{}, vm.ErrCreateInput
		}
		first = op
	}
	return first, nil
}
