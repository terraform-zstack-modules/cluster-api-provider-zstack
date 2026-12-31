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
	"errors"
	"testing"
	"time"

	g "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/compute"
)

type sampledJournal struct {
	g.Journal
	reads  int
	sample func(context.Context, int) ([]g.Ref, error)
}

func (j *sampledJournal) Pending(ctx context.Context, _ g.Site) ([]g.Ref, error) {
	j.reads++
	return j.sample(ctx, j.reads)
}

func TestClosedWaitsForActualDrain(t *testing.T) {
	f := new(frame)
	j := new(sampledJournal)
	f.Router.Sites = []compute.Site{{Journal: j}}
	j.sample = func(_ context.Context, n int) ([]g.Ref, error) {
		if n == 1 {
			return []g.Ref{{ID: "busy"}}, nil
		}
		return nil, nil
	}
	if !f.closed(t.Context()) || j.reads != 2 {
		t.Fatal("expected one transient lease followed by an empty journal")
	}
	j.reads = 0
	j.sample = func(context.Context, int) ([]g.Ref, error) {
		return nil, errors.New("read failed")
	}
	if f.closed(t.Context()) || j.reads != 1 {
		t.Fatal("read errors must block without retry")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Millisecond)
	defer cancel()
	j.sample = func(context.Context, int) ([]g.Ref, error) {
		return []g.Ref{{ID: "busy"}}, nil
	}
	if f.closed(ctx) || ctx.Err() == nil {
		t.Fatal("a timeout is not proof of closure")
	}
}
