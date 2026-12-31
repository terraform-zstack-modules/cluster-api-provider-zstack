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

package guest

import (
	"context"
	"reflect"
	"time"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	g "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	nv "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/nodeverify"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/guest/policy"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/registration"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
)

type TargetKey struct {
	Infrastructure client.ObjectKey
	Evidence       g.Evidence
	Window         policy.Window
}

type Observation struct {
	Target  nv.Target
	System  types.UID
	Revoked bool
	Files   *reg.CleanupFiles
}

// Targets shares one pinned workload connection for a synchronous cancellation
// inventory. The caller checks the original drain, detach and tag records before
// requesting cleanup proof. Only observations escape, never a client or key.
func (r Controller) Targets(ctx context.Context, l lease.Lease, h registration.History, keys []TargetKey, inspect func(TargetKey, nv.Target, types.UID) (bool, error)) (map[string]Observation, error) {
	if r.Load == nil || inspect == nil || len(keys) == 0 {
		return nil, errDenied
	}
	out := make(map[string]Observation, len(keys))
	nodes := make(map[types.UID]bool)
	var shared targetSession
	defer shared.close()
	for _, k := range keys {
		id := k.Evidence.Create.ID
		if _, duplicate := out[id]; duplicate || k.Evidence.Retirement != nil || ctx.Err() != nil {
			return nil, errDenied
		}
		p, current, history, err := r.Load(ctx, l.RequestUID)
		if err != nil || p != nil || !sameCluster(l, h, current, history) {
			return nil, errDenied
		}
		f, err := r.bind(ctx, nil, current, history, k.Infrastructure)
		if err != nil || !f.matchesTarget(ctx, k) || nodes[f.t.Subject.NodeUID] {
			return nil, errDenied
		}
		if !shared.attach(ctx, f) {
			return nil, errDenied
		}
		if !f.live(ctx) || !f.matchesTarget(ctx, k) {
			return nil, errDenied
		}
		o := Observation{Target: f.t, System: f.w.system}
		read, err := inspect(k, o.Target, o.System)
		if err != nil {
			return nil, err
		}
		if read {
			if !f.live(ctx) || !f.matchesTarget(ctx, k) || !f.node(ctx) {
				return nil, errDenied
			}
			o.Revoked = f.revoked(ctx)
			if o.Revoked {
				pub, e := f.publisher(ctx)
				if e != nil {
					return nil, errDenied
				}
				o.Files, _ = r.cleanupFiles(ctx, f.t, pub.Check(f.t))
			}
		}
		nodes[f.t.Subject.NodeUID] = true
		out[id] = o
	}
	if ctx.Err() != nil || !time.Now().Before(h.Until) {
		return nil, errDenied
	}
	return out, nil
}

type targetSession struct {
	w *cluster
}

func (s *targetSession) attach(ctx context.Context, f *frame) bool {
	if s.w == nil {
		if f.open(ctx, false) != nil {
			return false
		}
		s.w = f.w
		return true
	}
	var ns core.Namespace
	if s.w.system == "" || s.w.api.Get(ctx, client.ObjectKey{Name: meta.NamespaceSystem}, &ns) != nil || ns.UID != s.w.system || ns.DeletionTimestamp != nil {
		return false
	}
	f.w = s.w
	return f.node(ctx)
}

func (s *targetSession) close() {
	if s.w != nil {
		s.w.close()
		s.w = nil
	}
}

func sameCluster(l lease.Lease, h registration.History, current lease.Lease, history registration.History) bool {
	return current == l && h.Revision != "" && time.Now().Before(h.Until) && reflect.DeepEqual(h, history)
}

func (f *frame) matchesTarget(ctx context.Context, k TargetKey) bool {
	if !f.sameOrigin(k.Evidence) || f.t.Infrastructure != k.Infrastructure || f.p != nil || f.e.Stop != k.Evidence.Stop || f.e.Start != k.Evidence.Start {
		return false
	}
	e, err := f.evidence(ctx, k.Evidence.Create)
	if err != nil || !f.sameOrigin(e) || e.Retirement != nil || e.Stop != f.e.Stop || e.Start != f.e.Start {
		return false
	}
	w, err := f.window(ctx)
	now := time.Now()
	return err == nil && w == k.Window && w.AllowCancel && !now.Before(w.Opens) && now.Before(w.Closes) && now.Before(f.h.Until)
}
