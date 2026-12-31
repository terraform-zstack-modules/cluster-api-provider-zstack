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
	"testing"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

func TestTagDispatchBoundary(t *testing.T) {
	const (
		claimStep                = "claim"
		pendingRead              = "pendingRead"
		priorWrite               = "priorWrite"
		pendingWrite             = "pendingWrite"
		writeIssue               = "writeIssue"
		failedRevoke             = "failedRevoke"
		tagClaimUnconfirmed      = "tagClaimUnconfirmed"
		tagFinishUnconfirmed     = "tagFinishUnconfirmed"
		tagActivationUnconfirmed = "tagActivationUnconfirmed"
		missingStore             = "missingStore"
		forgedRefusal            = "forgedRefusal"
	)
	for _, tc := range []struct {
		name   string
		read   bool
		refuse int
		want   error
	}{
		{"writeBeforeBegin", false, 1, ErrRemovalNotDispatched},
		{writeIssue, false, 0, ErrRemovalNotDispatched},
		{"readBeforeClaim", true, 2, ErrRemovalNotDispatched},
		{"writeBeforeClaim", false, 2, ErrRemovalNotDispatched},
		{"activatedRead", true, 3, ErrRemovalNotDispatched},
		{"claimedWrite", false, 3, ErrDenied},
		{priorWrite, true, 2, ErrDenied},
		{pendingWrite, true, 2, ErrDenied},
		{pendingRead, false, 2, ErrDenied},
		{missingStore, true, 2, ErrDenied},
		{tagClaimUnconfirmed, false, 0, ErrDenied},
		{tagFinishUnconfirmed, false, 2, ErrRevocation},
		{tagActivationUnconfirmed, true, 0, ErrUncertain},
		{"tagResponseUnconfirmed", false, 0, ErrUncertain},
		{failedRevoke, true, 3, ErrRevocation},
		{forgedRefusal, true, 1, ErrDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := startFixtureWithHook(t, c.Cloud, func(r request) bool { return tc.name != writeIssue || r.Method != issue })
			ctx := t.Context()
			write := f.auth.Target
			write.Action, write.OperationID, write.TagUUID = RemoveTag, id(123), id(124)
			read := write
			read.Action, read.ReadOf = ReadOriginal, RemoveTag
			f.auth.Target = write
			if tc.read {
				f.auth.Target = read
			}
			f.badInspect.Store(tc.name == failedRevoke)
			f.lostActivation.Store(tc.name == tagActivationUnconfirmed)
			cl := f.client(t)
			switch tc.name {
			case pendingWrite, pendingRead, priorWrite:
				old := write
				if tc.name == pendingRead {
					old = read
				}
				ref := Ref{Site: f.auth.Site, ID: id(999)}
				if err := f.store.Begin(ctx, ref, old); err != nil {
					t.Fatal(err)
				}
				if tc.name == priorWrite && (f.store.Claim(ctx, ref, old) != nil || f.store.Finish(ctx, ref) != nil) {
					t.Fatal("setup claim")
				}
			case missingStore:
				cl.journal = Store{API: unreadablePowerJournal{f.store.API}, Namespace: f.store.Namespace}
			case tagClaimUnconfirmed:
				cl.journal = &dispatchJournal{Journal: f.store, fail: claimStep}
			case tagFinishUnconfirmed:
				cl.journal = &dispatchJournal{Journal: f.store, fail: finishFailure}
			}
			n := 0
			cl.resolve = func(context.Context, Target) (Authorization, error) {
				n++
				if n == tc.refuse {
					if tc.name == forgedRefusal {
						return Authorization{}, ErrRemovalNotDispatched
					}
					return Authorization{}, ErrDenied
				}
				return f.auth, nil
			}
			out, err := cl.Execute(ctx, Command{Target: f.auth.Target})
			if err != tc.want || out != (Result{}) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if err == ErrRemovalNotDispatched && (f.active.Load() != 0 || !cl.removalUnclaimed(ctx, f.auth.Target)) {
				t.Fatal("loan still active or fenced")
			}
		})
	}
}
