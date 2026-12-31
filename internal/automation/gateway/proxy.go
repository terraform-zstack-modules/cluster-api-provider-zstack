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
	"crypto/rand"
	"encoding/hex"
	"encoding/json"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

// Command contains no URL, platform credential, arbitrary header or SDK method.
// Only Create carries a body. The SDK rebuilds it from these exact fields.
type Command struct {
	Target    Target
	Create    *c.CreateRequest
	Bootstrap []byte
	Member    *MemberQuery `json:"Member,omitempty"`
}

func (Command) String() string   { return redacted }
func (Command) GoString() string { return redacted }

// CreateCommand separates the intentionally non-JSON Bootstrap for transport.
func CreateCommand(t Target, r c.CreateRequest) Command {
	data := r.Bootstrap.Bytes()
	r.Bootstrap = c.Bootstrap{}
	return Command{Target: t, Create: &r, Bootstrap: data}
}

// Digest must be calculated independently over the approved intent at the site.
func (q Command) Digest() string { return "sha256:" + key(q) }

func (q Command) valid(s Site) bool {
	if !q.Target.valid(s.Scope) {
		return false
	}
	if q.Target.ReadOf == ResolveMember {
		if q.Member == nil || q.Member.Outcome != c.Completed || q.Create != nil || q.Bootstrap != nil {
			return false
		}
		old := q.Member.Old
		return old == (cloud.Member{}) || old.Binding == q.Target.Create.Binding && valid(compact, old.NICID) && old.Address != ""
	}
	if q.Member != nil {
		return false
	}
	if q.Target.Action != CreateVM {
		return q.Create == nil && q.Bootstrap == nil
	}
	return q.Create != nil && q.Create.Operation == q.Target.Create && q.Create.FixedIP == "" && len(q.Create.Bootstrap.Bytes()) == 0 && len(q.Bootstrap) > 0
}

// MemberQuery binds the approved completed creation to this discovery. Only
// removal can supply the previous member. Attach never accepts a candidate IP.
type MemberQuery struct {
	Outcome c.Outcome
	Old     cloud.Member
}

type Inventory struct {
	Member  cloud.Member
	Network cloud.EndpointNetwork
}

// Result is a bounded projection. No RAW SDK responses or bearer material.
type Result struct {
	PowerPending  bool   `json:"PowerPending,omitempty"`
	CatalogSHA256 string `json:"CatalogSHA256,omitempty"`
	Outcome       c.Outcome
	Reason        c.Reason
	TaskID        string
	Instance      *c.Instance
	PlatformCopy  vm.CopyState
	Inventory     *Inventory       `json:"Inventory,omitempty"`
	Recycle       *c.RecycleTarget `json:"Recycle,omitempty"`
}

const redacted = "[redacted]"
const execute = "Execute"

// Execute loans one Ref and consumes it over the same pinned mTLS origin.
func (cl *Client) Execute(ctx context.Context, q Command) (Result, error) {
	if cl == nil || !q.valid(cl.site) {
		return Result{}, ErrDenied
	}
	var out Result
	err := cl.with(ctx, q.Target, func(ctx context.Context, ref Ref, _ Target) error {
		var nonce [16]byte
		_, _ = rand.Read(nonce[:])
		msg := request{Version: protocol, Method: execute, Nonce: hex.EncodeToString(nonce[:]), Ref: ref, Command: &q}
		raw, err := json.Marshal(msg)
		defer clear(raw)
		if err != nil || len(raw) > maxBody {
			return ErrDenied
		}
		r, err := cl.issuer.post(ctx, raw)
		if err != nil || !r.matches(msg) || !r.Result.recycleMatches(q.Target) {
			return ErrUncertain
		}
		out = *r.Result
		return nil
	})
	// with has completed all deferred revocation, inspection and Finish
	// checks. Never infer non-dispatch from a remote error or failed Claim.
	if err == errCreateActivated {
		if out == (Result{}) && cl.createUnclaimed(ctx, q.Target) {
			return Result{}, ErrCreateNotDispatched
		}
		return Result{}, ErrDenied
	}
	if err == errRemovalBeforeClaim {
		if out == (Result{}) && cl.removalUnclaimed(ctx, q.Target) {
			return Result{}, ErrRemovalNotDispatched
		}
		return Result{}, ErrDenied
	}
	if err == errPowerBeforeClaim {
		if out == (Result{}) && cl.PowerUnclaimed(ctx, q.Target) {
			return Result{}, ErrPowerNotDispatched
		}
		return Result{}, ErrDenied
	}
	return out, err
}

// A job response or an ordinary VM lookup must never stand in for a disk
// inspection. Older gateways omit this projection and fail closed here.
func (r Result) recycleMatches(t Target) bool {
	if r.PowerPending {
		return t.Action == ReadOriginal && power(t) && t.TaskID == "" && r == (Result{PowerPending: true})
	}
	if t.Action == ResolveCatalog {
		return valid(digest, r.CatalogSHA256) && r == (Result{Outcome: c.Completed, CatalogSHA256: r.CatalogSHA256})
	}
	if r.CatalogSHA256 != "" {
		return false
	}
	if t.Action == ReadOriginal && t.ReadOf == ResolveMember {
		return r.Inventory != nil && r.Inventory.Member.Binding == t.Create.Binding && r == (Result{Outcome: c.Completed, Inventory: r.Inventory})
	}
	if r.Inventory != nil {
		return false
	}
	if t.Action != ReadOriginal || t.ReadOf != RetireVM || t.TaskID != "" {
		return r.Recycle == nil
	}
	v := r.Recycle
	return v != nil && r.Instance == nil && r.TaskID == "" && r.Outcome == c.Completed &&
		r.Reason == c.NoFailure && r.PlatformCopy == vm.CopyUnknown &&
		v.Binding == t.Create.Binding && v.RootVolumeUUID == t.RootUUID && v.RootVolumeUUID != v.Binding.VMUUID &&
		valid(compact, v.ImageID) && (v.State == c.Present || v.State == c.InRecycleBin)
}

// CatalogDigest covers the complete descriptor, including versions, both
// offerings, architecture, disk size and the complete ordered L3 ranges.
func CatalogDigest(q cloud.CatalogQuery) string { return "sha256:" + key(q) }
