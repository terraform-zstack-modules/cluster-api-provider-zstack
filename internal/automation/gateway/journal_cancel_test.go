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

	core "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

func TestCancellationExcludesDispatch(t *testing.T) {
	ctx := t.Context()
	f := startFixture(t, c.Cloud)
	site, target := f.auth.Site, f.auth.Target
	ref := Ref{Site: site, ID: id(12)}
	for _, first := range []string{"dispatch", "cancel", "concurrent"} {
		t.Run(first, func(t *testing.T) {
			store := Store{Namespace: f.store.Namespace, API: fake.NewClientBuilder().WithInterceptorFuncs(interceptor.Funcs{
				Create: func(ctx context.Context, api client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
					obj.SetUID("test-uid")
					return api.Create(ctx, obj, opts...)
				},
			}).Build()}
			if store.Begin(ctx, ref, target) != nil {
				t.Fatal("begin")
			}
			var claim, cancel error
			switch first {
			case "dispatch":
				claim = store.Claim(ctx, ref, target)
				cancel = store.FenceCreate(ctx, site, target)
				if claim != nil {
					t.Fatal("dispatch")
				}
			case "cancel":
				cancel = store.FenceCreate(ctx, site, target)
				claim = store.Claim(ctx, ref, target)
				if cancel != nil {
					t.Fatal("cancel")
				}
			default:
				done := make(chan error, 1)
				go func() { done <- store.Claim(ctx, ref, target) }()
				cancel = store.FenceCreate(ctx, site, target)
				claim = <-done
			}
			if (claim == nil) == (cancel == nil) {
				t.Fatal("exactly one writer must win")
			}
			if (store.FenceCreate(ctx, site, target) == nil) != (cancel == nil) {
				t.Fatal("restart changed outcome")
			}
			other := target
			other.OperationID, other.Create.ID = id(13), id(13)
			if store.FenceCreate(ctx, site, other) == nil {
				t.Fatal("same VM different operation")
			}
			other = target
			other.Create.Binding.VMUUID = id(14)
			if store.FenceCreate(ctx, site, other) == nil {
				t.Fatal("same operation different VM")
			}
			if cancel == nil {
				var rows core.ConfigMapList
				if store.API.List(ctx, &rows) != nil {
					t.Fatal("list")
				}
				for i := range rows.Items {
					row := &rows.Items[i]
					if row.Data["cancelled"] != "" && row.Data[targetKey] == key(target) {
						row.Data["ref"] = ref.ID
						if store.API.Update(ctx, row) != nil || store.FenceCreate(ctx, site, target) == nil {
							t.Fatal("damaged seal")
						}
						return
					}
				}
				t.Fatal("missing immutable seal")
			}
		})
	}
}

func TestCancellationResumesPartialSeal(t *testing.T) {
	ctx := t.Context()
	f := startFixture(t, c.ZSvirt)
	site, target := f.auth.Site, f.auth.Target
	ref := Ref{Site: site, ID: id(15)}
	fail := true
	second := claimNames(site, target)[1]
	store := Store{Namespace: f.store.Namespace, API: fake.NewClientBuilder().WithInterceptorFuncs(interceptor.Funcs{
		Create: func(ctx context.Context, api client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if fail && obj.GetName() == second {
				return ErrDenied
			}
			obj.SetUID("test-uid")
			return api.Create(ctx, obj, opts...)
		},
	}).Build()}
	if store.Begin(ctx, ref, target) != nil || store.FenceCreate(ctx, site, target) == nil || store.CreateFenced(ctx, site, target) {
		t.Fatal("partial seal cannot authorize cancellation")
	}
	fail = false
	if store.Claim(ctx, ref, target) == nil {
		t.Fatal("late issuer obtained a partial seal")
	}
	if store.FenceCreate(ctx, site, target) != nil || !store.CreateFenced(ctx, site, target) {
		t.Fatal("lost response not recoverable")
	}
	if store.Finish(ctx, ref) != nil || !store.CreateFenced(ctx, site, target) {
		t.Fatal("session cleanup removed seal")
	}
	pending, err := store.Pending(ctx, site)
	if err != nil || len(pending) != 0 {
		t.Fatal("seal interpreted as session")
	}
}
