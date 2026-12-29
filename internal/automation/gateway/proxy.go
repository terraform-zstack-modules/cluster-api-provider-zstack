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

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

// Command contains no URL, platform credential, arbitrary header or SDK method.
// Only Create carries a body. The SDK rebuilds it from these exact fields.
type Command struct {
	Target    Target
	Create    *c.CreateRequest
	Bootstrap []byte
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
	if q.Target.Action != CreateVM {
		return q.Create == nil && q.Bootstrap == nil
	}
	return q.Create != nil && q.Create.Operation == q.Target.Create && q.Create.FixedIP == "" && len(q.Create.Bootstrap.Bytes()) == 0 && len(q.Bootstrap) > 0
}

// Result is a bounded projection. No RAW SDK responses or bearer material.
type Result struct {
	Outcome      c.Outcome
	Reason       c.Reason
	TaskID       string
	Instance     *c.Instance
	PlatformCopy vm.CopyState
}

const redacted = "[redacted]"
const execute = "Execute"

// Execute loans one Ref and consumes it over the same pinned mTLS origin.
func (cl *Client) Execute(ctx context.Context, q Command) (Result, error) {
	if cl == nil || !q.valid(cl.site) {
		return Result{}, ErrDenied
	}
	var out Result
	err := cl.With(ctx, q.Target, func(ctx context.Context, ref Ref, _ Target) error {
		var nonce [16]byte
		_, _ = rand.Read(nonce[:])
		msg := request{Version: protocol, Method: execute, Nonce: hex.EncodeToString(nonce[:]), Ref: ref, Command: &q}
		raw, err := json.Marshal(msg)
		defer clear(raw)
		if err != nil || len(raw) > maxBody {
			return ErrDenied
		}
		r, err := cl.issuer.post(ctx, raw, true)
		if err != nil || !r.matches(msg) {
			return ErrUncertain
		}
		out = *r.Result
		return nil
	})
	return out, err
}
