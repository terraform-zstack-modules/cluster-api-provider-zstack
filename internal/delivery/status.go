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
	"errors"
	"reflect"
	"strings"
	"time"

	auth "k8s.io/api/authentication/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/controller"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/workload"
)

// ViewGrant belongs to the administrator, outside the caller's request.
// The probe log and action samples must be protected by the same boundary.
type ViewGrant struct {
	Namespace         string    `json:"namespace"`
	Name              string    `json:"name"`
	ClusterUID        types.UID `json:"clusterUID"`
	InfrastructureUID types.UID `json:"infrastructureUID"`
	Principal         string    `json:"principal"`
	PrincipalUID      string    `json:"principalUID"`
	ValidUntil        time.Time `json:"validUntil"`
	MaxAgeSeconds     int32     `json:"maxAgeSeconds"`
}

type Progress struct {
	Key                         string
	Machine, OperationID, Phase string
	Generation                  int64
}

type Status struct {
	ObservedAt            time.Time
	ClusterUID            types.UID
	Generation            int64
	ControlPlane, Workers Replicas
	Operations            []Progress
	Report                cluster.WorkloadReport
	Phase, ProbeReason    string
	Blockers              []cluster.Blocker
	BusinessReady         bool
	Diagnostics           []cluster.Blocker `json:",omitempty"`
}

var ErrObservation = errors.New("CurrentObservationUnavailable")

func (g ViewGrant) authorized(ctx context.Context, api client.Client) bool {
	if api == nil || g.ClusterUID == "" || g.InfrastructureUID == "" || g.PrincipalUID == "" ||
		!strings.HasPrefix(g.Principal, "system:serviceaccount:") || g.MaxAgeSeconds < 1 ||
		!time.Now().Before(g.ValidUntil) || len(validation.IsDNS1123Label(g.Name)) != 0 ||
		len(validation.IsDNS1123Label(g.Namespace)) != 0 {
		return false
	}
	review := &auth.SelfSubjectReview{}
	if api.Create(ctx, review) != nil {
		return false
	}
	user := review.Status.UserInfo
	return user.UID == g.PrincipalUID && user.Username == g.Principal
}

// ReadStatus takes no cached state. Invoke again after a watch interruption,
// resource expiration or notification. Notification payloads are never trusted.
func ReadStatus(ctx context.Context, api client.Client, g ViewGrant, path string, load func() ([]cluster.ProbeEvidence, error)) (Status, error) {
	if !g.authorized(ctx, api) {
		return Status{}, denied
	}
	store := registration.Store{Path: path, Reader: api, FirstCreate: controller.FirstCreate}
	sessions, err := store.Sessions()
	if err != nil {
		return Status{}, ErrObservation
	}
	source := workload.Reader{Management: api, Authorize: store.AuthorizeWorkload}
	r := observer{api: api, store: store, sessions: sessions, source: source}
	out, err := r.observe(ctx, g)
	closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 12*time.Second)
	defer cancel()
	if first := sessions.Close(closeCtx); first != nil && sessions.Close(closeCtx) != nil {
		return Status{}, ErrObservation
	}
	if err != nil {
		return Status{}, err
	}
	if !g.authorized(ctx, api) {
		return Status{}, denied
	}
	var log []cluster.ProbeEvidence
	if load != nil {
		log, err = load()
		if err != nil {
			return Status{}, ErrObservation
		}
	}
	out.evaluate(log, time.Now(), time.Duration(g.MaxAgeSeconds)*time.Second)
	return out, nil
}

func latest(log []cluster.ProbeEvidence) (cluster.ProbeEvidence, bool) {
	var latestRound cluster.ProbeEvidence
	records := map[string]cluster.ProbeEvidence{}
	for _, e := range log {
		if e.Round == "" || e.StartedAt.IsZero() {
			return cluster.ProbeEvidence{}, false
		}
		if prior, exists := records[e.Round]; exists && !reflect.DeepEqual(prior, e) {
			return cluster.ProbeEvidence{}, false
		}
		records[e.Round] = e
		if e.StartedAt.After(latestRound.StartedAt) {
			latestRound = e
		}
	}
	for _, e := range records {
		if e.Round != latestRound.Round && e.StartedAt.Equal(latestRound.StartedAt) {
			return cluster.ProbeEvidence{}, false
		}
	}
	return latestRound, true
}

func (s *Status) block(object, stage, reason, action string) {
	s.Blockers = append(s.Blockers, cluster.Blocker{Object: object, Stage: stage, Reason: reason, Action: action})
}

func (s *Status) evaluate(log []cluster.ProbeEvidence, now time.Time, age time.Duration) {
	s.ObservedAt = now.UTC()
	e, valid := latest(log)
	s.ProbeReason = e.Reason(s.Report, now, age)
	if !valid {
		s.ProbeReason = "ProbeLogInvalid"
	}
	s.Blockers = append(s.Blockers, s.Report.Blockers...)
	if len(s.Report.ProbeMembers()) == 0 && len(s.Blockers) == 0 {
		s.block("Cluster", "Identity", "IncompleteInventory", "重新读取当前机器、节点与受保护身份")
	}
	s.BusinessReady = false
	if len(s.Blockers) > 0 {
		s.Phase = s.Blockers[0].Stage
		s.Report.Blockers = s.Blockers
		return
	}
	if s.ProbeReason != cluster.ProbePassed {
		s.Phase = "Probe"
		s.block("NetworkProbe", s.Phase, s.ProbeReason, "核对最新轮次、有效期、三条路径和清理记录，按授权另行运行探针")
		return
	}
	s.Phase = "Available"
	s.BusinessReady = true
}

// ProbeStatus applies the same read-only decision to a complete, protected
// workload observation. It performs no API calls or ledger writes.
func ProbeStatus(report cluster.WorkloadReport, latest cluster.ProbeEvidence, now time.Time, age time.Duration) Status {
	s := Status{ClusterUID: report.ClusterUID, Report: report}
	var log []cluster.ProbeEvidence
	if latest.Round != "" {
		log = []cluster.ProbeEvidence{latest}
	}
	s.evaluate(log, now, age)
	return s
}
