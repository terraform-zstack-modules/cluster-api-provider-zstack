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

package delivery

import (
	"context"
	"slices"
	"time"

	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
)

// Follow treats watch data only as a hint. It refreshes from direct reads
// on every event, including 410 and disconnect, then returns for re-watch.
// A read failure invalidates the previous view; never serve stale successes.
func Follow(ctx context.Context, events <-chan watch.Event, relist func(context.Context) (Status, error),
	publish func(Status)) error {
	var previous Status
	for {
		s, err := relist(ctx)
		if err != nil || s.ClusterUID == "" || previous.ClusterUID != "" && older(previous, s) {
			publish(Status{})
			return ErrObservation
		}
		publish(s)
		previous = s
		if events == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case event, ok := <-events:
			if !ok || event.Type == watch.Error {
				events = nil
			}
		}
	}
}

func older(before, current Status) bool {
	if current.ClusterUID != before.ClusterUID || current.Generation < before.Generation ||
		current.Workers.Generation < before.Workers.Generation || current.ControlPlane.Generation < before.ControlPlane.Generation {
		return true
	}
	for _, prior := range before.Operations {
		for _, now := range current.Operations {
			if prior.OperationID != "" && prior.OperationID == now.OperationID && prior.Generation > now.Generation {
				return true
			}
		}
	}
	return false
}

// ActionEvent is a trusted platform completion or management visibility
// observation. The two time sources must be independently comparable.
type ActionEvent struct {
	ClusterUID             types.UID
	OperationID            string
	CompletedAt, VisibleAt time.Time
	Comparable             bool
}

type Sample struct {
	Key                       string
	CompletedAt, FirstVisible time.Time
	State                     string
	DelaySeconds              *float64
}

type Latency struct {
	Samples                              []Sample
	Valid, Over60, Missing, Incomparable int
	P95Seconds                           *float64
}

type action struct {
	sample    Sample
	uncertain bool
}

func (a *action) merge(e ActionEvent) {
	s := &a.sample
	a.uncertain = a.uncertain || !e.Comparable
	if !e.CompletedAt.IsZero() {
		if !s.CompletedAt.IsZero() && !s.CompletedAt.Equal(e.CompletedAt) {
			a.uncertain = true
		}
		s.CompletedAt = e.CompletedAt
	}
	if !e.VisibleAt.IsZero() && (s.FirstVisible.IsZero() || s.FirstVisible.After(e.VisibleAt)) {
		s.FirstVisible = e.VisibleAt
	}
}

// Summarize is descriptive, never a latency sign-off. Call per platform and
// cluster. Keep missing timestamps distinct from valid zero-second latencies.
func Summarize(uid types.UID, events []ActionEvent) (Latency, error) {
	groups := map[string]*action{}
	for _, e := range events {
		if uid == "" || uid != e.ClusterUID || e.OperationID == "" {
			return Latency{}, ErrObservation
		}
		key := fingerprint([]string{string(uid), e.OperationID})
		if groups[key] == nil {
			groups[key] = &action{sample: Sample{Key: key}}
		}
		groups[key].merge(e)
	}
	var out Latency
	delays := make([]float64, 0, len(groups))
	for _, a := range groups {
		s := a.sample
		switch {
		case s.CompletedAt.IsZero() || s.FirstVisible.IsZero():
			s.State = "Missing"
			out.Missing++
		case a.uncertain || s.FirstVisible.Before(s.CompletedAt):
			s.State = "Incomparable"
			out.Incomparable++
		default:
			delay := s.FirstVisible.Sub(s.CompletedAt).Seconds()
			s.DelaySeconds = &delay
			delays = append(delays, delay)
			out.Valid++
			s.State = "Observed"
			if delay > 60 {
				s.State = "Over60"
				out.Over60++
			}
		}
		out.Samples = append(out.Samples, s)
	}
	slices.SortFunc(out.Samples, func(a, b Sample) int { return a.FirstVisible.Compare(b.FirstVisible) })
	slices.Sort(delays)
	if out.Valid > 0 {
		out.P95Seconds = &delays[(out.Valid*95+99)/100-1]
	}
	return out, nil
}
