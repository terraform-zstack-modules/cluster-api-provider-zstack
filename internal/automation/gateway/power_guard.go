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

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// beforeDispatch is set only by the server while holding the site's dispatch
// lock. A loan may have been issued before a sibling's power command. Never
// turn this temporary exclusion into a change to its activation or logout.
type beforeDispatch struct{}

func (p Platform) allowRead(ctx context.Context, v Permit) bool {
	t := v.Target
	if t.Action != ReadOriginal || p.EvidenceUID == "" {
		return true
	}
	key := client.ObjectKey{Namespace: p.Access.Registration.Credential.Namespace, Name: EvidenceName}
	rows, err := ReadEvidence(ctx, p.API, key, p.EvidenceUID)
	if err != nil {
		return false
	}
	matched := false
	for _, e := range rows {
		if e.Create.ID != t.Create.ID && e.Create.Binding.VMUUID != t.Create.Binding.VMUUID {
			continue
		}
		if matched || e.Site != p.Site || e.Create != t.Create || e.RequestUID != t.RequestUID || e.InfrastructureUID != t.InfrastructureUID || e.ImageID != v.ImageID || e.NetworkID != v.NetworkID {
			return false
		}
		matched = true
		if !e.allowPowerRead(t) {
			return false
		}
	}
	// A VM lookup can predate creation. A power read needs its original claim.
	return matched || !power(t)
}

func (e Evidence) allowPowerRead(t Target) bool {
	// During a transition the ordinary VM, NIC, disk and tag projections
	// may be unavailable. Only the matching power observation may proceed.
	active := func(p PowerEvidence) bool { return p != (PowerEvidence{}) && !p.Completed }
	stopping, starting := active(e.Stop), active(e.Start)
	if !power(t) {
		return !stopping && !starting
	}
	if e.Outcome != c.Completed || t.TaskID != "" || stopping && starting {
		return false
	}
	original := t
	original.Action, original.ReadOf = t.ReadOf, ""
	proof := e.Stop
	if t.ReadOf == StartVM {
		if stopping {
			return false
		}
		proof = e.Start
	} else if starting {
		return false
	}
	return proof.SessionRevoked && proof.Target == original
}
