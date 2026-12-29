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

package vm

import (
	"encoding/json"
	"slices"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
)

// EncodeCreateRecord returns the canonical journal without storage metadata.
func EncodeCreateRecord(record CreateRecord) (string, error) {
	record.Revision = ""
	data, err := json.Marshal(record)
	return string(data), err
}

// ReadCreateRecord verifies the original finalizer, binding and canonical journal.
func ReadCreateRecord(obj *infrav1.ZStackMachine) (CreateRecord, error) {
	var record CreateRecord
	raw := obj.Annotations[infrav1.CreateJournalAnnotation]
	if !slices.Contains(obj.Finalizers, infrav1.MachineFinalizer) || obj.Annotations[infrav1.InstanceBindingAnnotation] == "" ||
		json.Unmarshal([]byte(raw), &record) != nil || record.State < Prepared || record.State > Rejected {
		return record, ErrCreateRecord
	}
	canonical, err := EncodeCreateRecord(record)
	// Older claims do not identify a delivery. They remain readable but
	// cannot authorize cleanup of any current Secret revision.
	if record.Delivery != (DeliveryVersion{}) && (record.State != Claimed || !record.Delivery.Valid()) {
		return record, ErrCreateRecord
	}
	if err != nil || canonical != raw {
		return record, ErrCreateRecord
	}
	record.Revision = obj.ResourceVersion
	return record, nil
}
