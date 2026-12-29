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

package webhook

import "k8s.io/apimachinery/pkg/util/validation/field"

// ValidateReplicas is a delivery preflight for the single-control-plane
// prototype. Invoke before submitting a cluster or resizing its worker pool.
// Worker capacity is a trusted quota observation for the target pool, including
// already allocated slots. No admission hooks are installed on upstream kinds.
func ValidateReplicas(controlPlane, workers, workerCapacity int32) field.ErrorList {
	var errs field.ErrorList
	cp := field.NewPath("controlPlane", "replicas")
	pool := field.NewPath("workers", "replicas")
	switch {
	case controlPlane < 1:
		errs = append(errs, field.Invalid(cp, controlPlane, "InvalidReplicaCount"))
	case controlPlane > 1:
		errs = append(errs, field.Invalid(cp, controlPlane, "UnsupportedTopology"))
	}
	switch {
	case workers < 1:
		errs = append(errs, field.Invalid(pool, workers, "InvalidReplicaCount"))
	case workers > workerCapacity:
		errs = append(errs, field.Invalid(pool, workers, "QuotaExceeded"))
	}
	return errs
}
