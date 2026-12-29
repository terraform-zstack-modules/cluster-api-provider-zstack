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
	"context"

	"k8s.io/apimachinery/pkg/types"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
)

// A stage is an observation. Durable side effects are owned by their
// respective reconcilers, never by the request status writer.
type Stage uint8

const (
	Unverified Stage = iota
	Approving
	Submitting
	Registered
	InfrastructureReady
	InstallingNetwork
	Scaling
	Draining
	VerifyingCleanup
	Probing
	Delivered
	Cancelling
	Released
)

type Progress struct {
	Stage                         Stage
	ClusterUID, InfrastructureUID types.UID
}

// Flow must check live authorization and generation before each write.
// Cancel may release the finalizer only after verifying every original claim.
type Flow interface {
	Advance(context.Context, approval.Target, int64) (Progress, error)
	Cancel(context.Context, approval.Target) (Progress, error)
}
