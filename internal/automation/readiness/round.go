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

// Package readiness coordinates durable attempts without granting the status
// reader permission to launch workloads or retrieve client credentials.
package readiness

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/cni"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/readiness/probe"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
)

var (
	ErrPending     = errors.New("ProbeCleanupPending")
	ErrUnavailable = errors.New("ProbeUnavailable")
)

// Monitor is bound to one protected registration. API must bypass the cache.
// Observe returns an independent complete platform and CAPI observation.
type Monitor struct {
	API        client.Client
	Namespace  string
	Management delivery.ManagementTarget
	Target     probe.Target
	MaxAge     time.Duration
	Observe    func(context.Context) (cluster.WorkloadReport, error)
}

type State struct {
	Reason                          string
	BusinessReady, CleanupConfirmed bool
}

type attempt struct {
	System   string
	Latest   cluster.ProbeEvidence
	Receipts []probe.Receipt
}

type head struct {
	attempt
	cm core.ConfigMap
}

func (m Monitor) load(ctx context.Context) (*head, error) {
	if m.API == nil || m.Namespace == "" || m.Target.ClusterUID == "" || m.Target.SystemUID == "" || m.MaxAge <= 0 {
		return nil, ErrUnavailable
	}
	h := &head{}
	key := client.ObjectKey{Namespace: m.Namespace, Name: fmt.Sprintf("probe-%x", sha256.Sum256([]byte(m.Target.ClusterUID)))}
	err := m.API.Get(ctx, key, &h.cm)
	if apierrors.IsNotFound(err) {
		h.cm.ObjectMeta = metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace}
		h.System = string(m.Target.SystemUID)
		return h, nil
	}
	if err != nil || h.cm.DeletionTimestamp != nil || h.cm.ResourceVersion == "" || json.Unmarshal([]byte(h.cm.Data["attempt"]), &h.attempt) != nil ||
		h.Latest.Round == "" || h.Latest.ClusterUID != m.Target.ClusterUID || h.System != string(m.Target.SystemUID) {
		return nil, ErrUnavailable
	}
	return h, nil
}

func (h *head) save(ctx context.Context, api client.Client) error {
	data, err := json.Marshal(h.attempt)
	if err != nil {
		return ErrUnavailable
	}
	h.cm.Data = map[string]string{"attempt": string(data)}
	if h.cm.ResourceVersion == "" {
		err = api.Create(ctx, &h.cm)
	} else {
		err = api.Update(ctx, &h.cm)
	}
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

func (m Monitor) report(ctx context.Context) (cluster.WorkloadReport, error) {
	if m.Observe == nil {
		return cluster.WorkloadReport{}, ErrUnavailable
	}
	r, err := m.Observe(ctx)
	if err != nil || r.ClusterUID != m.Target.ClusterUID || r.Version != m.Target.Version {
		return cluster.WorkloadReport{}, ErrUnavailable
	}
	return r, nil
}

func (m Monitor) state(r cluster.WorkloadReport, h *head) State {
	s := delivery.ProbeStatus(r, h.Latest, time.Now(), m.MaxAge)
	return State{Reason: s.ProbeReason, BusinessReady: s.BusinessReady, CleanupConfirmed: h.Latest.Cleaned}
}

// Query only reads the latest attempt. It never receives a workload authority.
func (m Monitor) Query(ctx context.Context) (State, error) {
	r, err := m.report(ctx)
	if err != nil {
		return State{}, err
	}
	h, err := m.load(ctx)
	if err != nil {
		return State{}, err
	}
	return m.state(r, h), nil
}

type runFunc func(context.Context, cluster.WorkloadReport, string, func(probe.Receipt) error) (cluster.ProbeEvidence, error)

func (m Monitor) Reconcile(ctx context.Context, a cni.Authority) (State, error) {
	return m.runProbe(ctx, a, false)
}

// Reprobe never reuses a pre-maintenance success for recovery. An earlier
// attempt without confirmed cleanup continues to block all new writes.
func (m Monitor) Reprobe(ctx context.Context, a cni.Authority) (State, error) {
	return m.runProbe(ctx, a, true)
}

func (m Monitor) runProbe(ctx context.Context, a cni.Authority, fresh bool) (State, error) {
	return m.round(ctx, fresh, func(ctx context.Context, r cluster.WorkloadReport, id string, save func(probe.Receipt) error) (cluster.ProbeEvidence, error) {
		token, err := issue(ctx, m.Management, m.Target, a, runner)
		if err != nil {
			return cluster.ProbeEvidence{}, err
		}
		return probe.RunTracked(ctx, m.Target, a.CA, token, r, id, save)
	})
}

func (m Monitor) reconcile(ctx context.Context, run runFunc) (State, error) {
	return m.round(ctx, false, run)
}

func (m Monitor) round(ctx context.Context, fresh bool, run runFunc) (State, error) {
	r, err := m.report(ctx)
	if err != nil {
		return State{}, err
	}
	h, err := m.load(ctx)
	if err != nil {
		return State{}, err
	}
	s := m.state(r, h)
	if h.Latest.Round != "" && !s.CleanupConfirmed {
		return s, ErrPending
	}
	if !fresh && (s.BusinessReady || s.Reason == cluster.ProbeDegraded) {
		return s, nil
	}
	if len(r.ProbeMembers()) == 0 || time.Since(r.ObservedAt) > min(m.MaxAge, time.Minute) || r.ObservedAt.After(time.Now()) {
		return s, ErrUnavailable
	}
	h.Receipts = nil
	h.Latest = cluster.ProbeEvidence{ClusterUID: r.ClusterUID, Version: r.Version, Round: probe.NewRound(), StartedAt: time.Now().UTC(), Members: r.ProbeMembers()}
	if err = h.save(ctx, m.API); err != nil {
		return State{}, err
	}
	e, err := run(ctx, r, h.Latest.Round, func(p probe.Receipt) error {
		h.Receipts = append(h.Receipts, p)
		return h.save(ctx, m.API)
	})
	if err != nil {
		// Access failed before a probe write. Never reinstate the old success.
		h.Latest.Result = "AccessDenied"
		h.Latest.FinishedAt = time.Now().UTC()
		h.Latest.Cleaned = true
	} else {
		if e.Round != h.Latest.Round || e.ClusterUID != r.ClusterUID || e.Version != r.Version || !slices.Equal(e.Members, h.Latest.Members) {
			return State{}, ErrPending
		}
		h.Latest = e
	}
	finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if h.save(finish, m.API) != nil {
		return State{}, ErrPending
	}
	if err != nil {
		return m.state(r, h), ErrUnavailable
	}
	return m.Query(ctx)
}

// Recover may run only after the old writer is fenced. Supplemental receipts
// must come from protected create audit data for this exact attempt.
func (m Monitor) Recover(ctx context.Context, a cni.Authority, id string, audit []probe.Receipt) error {
	h, err := m.load(ctx)
	if err != nil || id == "" || id != h.Latest.Round {
		return ErrPending
	}
	if h.Latest.Cleaned {
		return nil
	}
	token, err := issue(ctx, m.Management, m.Target, a, runner)
	if err != nil || probe.Recover(ctx, m.Target, a.CA, token, id, append(h.Receipts, audit...)) != nil {
		return ErrPending
	}
	h.Latest.Cleaned = true
	h.Latest.Result = "Interrupted"
	h.Latest.FinishedAt = time.Now().UTC()
	return h.save(ctx, m.API)
}
