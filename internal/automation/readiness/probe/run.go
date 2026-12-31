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

package probe

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"maps"
	"net/netip"
	"strings"
	"time"

	v1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	core "k8s.io/client-go/kubernetes/typed/core/v1"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
)

type round struct {
	api       core.CoreV1Interface
	report    cluster.WorkloadReport
	evidence  *cluster.ProbeEvidence
	systemUID types.UID
	receipts  []resource
	uncertain bool
	journal   func(Receipt) error
}

type resource struct {
	name    string
	uid     types.UID
	service bool
}

const (
	failed   = "ObservationFailed"
	unsafe   = "ProbeSpecChanged"
	schedule = "PlacementFailed"
)

func (r *round) run(ctx context.Context) string {
	e := r.evidence
	if len(e.Members) == 0 || time.Since(r.report.ObservedAt) > time.Minute ||
		r.report.ObservedAt.After(e.StartedAt) || !r.current(ctx) {
		return "TargetRejected"
	}
	workers := make([]cluster.MemberStatus, 0, r.report.Workers)
	for _, m := range r.report.Members {
		if m.WorkerEligible {
			workers = append(workers, m)
		}
	}
	first, second := workers[0], workers[len(workers)-1]
	s := server(e.Round, first.NodeName)
	ready, reason := r.launch(ctx, first, s, &e.Server)
	if reason != "" {
		return reason
	}
	svc := service(s)
	created, err := r.api.Services(Namespace).Create(ctx, svc, metav1.CreateOptions{})
	if err != nil || created.UID == "" {
		r.uncertain = true
		return "ServiceCreateFailed"
	}
	r.receipts = append(r.receipts, resource{name: svc.Name, uid: created.UID, service: true})
	if !r.persist() {
		return failed
	}
	ip := created.Spec.ClusterIP
	if !validService(created, svc, ip) || !ipv4(ready.Status.PodIP) || ip == ready.Status.PodIP {
		return unsafe
	}
	domain := svc.Name + "." + Namespace + ".svc.cluster.local."
	c := client(e.Round, second.NodeName, ready.Status.PodIP, ip, domain)
	done, reason := r.launch(ctx, second, c, &e.Client)
	if reason != "" {
		return reason
	}
	if !responses(done, e) {
		return cluster.ProbeMismatch
	}
	live, err := r.api.Services(Namespace).Get(ctx, svc.Name, metav1.GetOptions{})
	if err != nil || live.UID != created.UID || !validService(live, svc, ip) {
		return unsafe
	}
	still, err := r.api.Pods(Namespace).Get(ctx, s.Name, metav1.GetOptions{})
	if err != nil || !unmodified(still, s) || still.Status.PodIP != ready.Status.PodIP || !isReady(still) ||
		r.report.CheckPlacement(first.NodeUID, ready.UID, still) != nil {
		return schedule
	}
	if !r.current(ctx) {
		return cluster.ProbeChanged
	}
	if len(workers) == 1 {
		return cluster.ProbeDegraded
	}
	if e.Server == e.Client {
		return schedule
	}
	return cluster.ProbePassed
}

func validService(got, want *v1.Service, ip string) bool {
	s := got.Spec
	return got.DeletionTimestamp == nil && got.Name == want.Name && s.Type == v1.ServiceTypeClusterIP &&
		ipv4(ip) && ip == s.ClusterIP && maps.Equal(s.Selector, want.Spec.Selector) &&
		len(s.Ports) == 1 && s.Ports[0] == want.Spec.Ports[0] && len(s.ExternalIPs) == 0
}

func ipv4(value string) bool {
	a, err := netip.ParseAddr(value)
	return err == nil && a.Is4() && a.IsGlobalUnicast()
}

func (r *round) launch(ctx context.Context, m cluster.MemberStatus, want *v1.Pod,
	placement *string) (*v1.Pod, string) {
	pods := r.api.Pods(Namespace)
	got, err := pods.Create(ctx, want, metav1.CreateOptions{})
	if err != nil || got.UID == "" {
		r.uncertain = true
		return nil, "PodCreateFailed"
	}
	r.receipts = append(r.receipts, resource{name: want.Name, uid: got.UID})
	if !r.persist() {
		return nil, failed
	}
	uid := got.UID
	for {
		if got.UID != uid || got.DeletionTimestamp != nil || !unmodified(got, want) {
			return nil, unsafe
		}
		if got.Spec.NodeName != "" {
			if b := r.report.CheckPlacement(m.NodeUID, uid, got); b != nil {
				return nil, b.Reason
			}
			*placement = cluster.ProbeIdentity(m)
			if got.Status.Phase == v1.PodFailed {
				return nil, "PodFailed"
			}
			if want.Labels["role"] == serverRole && isReady(got) ||
				want.Labels["role"] == clientRole && got.Status.Phase == v1.PodSucceeded {
				return got, ""
			}
		}
		select {
		case <-ctx.Done():
			return nil, "PodTimeout"
		case <-time.After(time.Second):
		}
		got, err = pods.Get(ctx, want.Name, metav1.GetOptions{})
		if err != nil {
			return nil, failed
		}
	}
}

func isReady(p *v1.Pod) bool {
	for _, c := range p.Status.Conditions {
		if c.Type == v1.PodReady {
			return c.Status == v1.ConditionTrue && p.Status.Phase == v1.PodRunning
		}
	}
	return false
}

func responses(p *v1.Pod, e *cluster.ProbeEvidence) bool {
	statuses := p.Status.ContainerStatuses
	if len(statuses) != 1 || statuses[0].Name != clientRole {
		return false
	}
	done := statuses[0].State.Terminated
	if done == nil || done.ExitCode != 0 {
		return false
	}
	lines := strings.Split(done.Message, "\n")
	if len(lines) != 4 || lines[3] != "" {
		return false
	}
	ok := true
	for i, out := range []*string{&e.PodIP, &e.ClusterIP, &e.DNS} {
		switch lines[i] {
		case "Match":
			*out = "capz-" + e.Round
		case "Mismatch", "Unavailable":
			*out = lines[i]
			ok = false
		default:
			return false
		}
	}
	return ok
}

func (r *round) current(ctx context.Context) bool {
	ns, err := r.api.Namespaces().Get(ctx, metav1.NamespaceSystem, metav1.GetOptions{})
	if err != nil || r.systemUID == "" || ns.UID != r.systemUID || ns.DeletionTimestamp != nil {
		return false
	}
	list, err := r.api.Nodes().List(ctx, metav1.ListOptions{})
	if err != nil || list.Continue != "" || len(list.Items) != len(r.report.Members) {
		return false
	}
	seen := map[types.UID]bool{}
	for _, n := range list.Items {
		if seen[n.UID] || n.DeletionTimestamp != nil || n.Status.NodeInfo.KubeletVersion != r.report.Version {
			return false
		}
		for _, m := range r.report.Members {
			if n.UID == m.NodeUID && n.Name == m.NodeName && n.Spec.ProviderID == m.ProviderID {
				_, cp := n.Labels["node-role.kubernetes.io/control-plane"]
				if m.ControlPlane != cp || !cp && n.Spec.Unschedulable {
					return false
				}
				for _, taint := range n.Spec.Taints {
					if taint.Key == "node.cloudprovider.kubernetes.io/uninitialized" ||
						!cp && (taint.Effect == v1.TaintEffectNoExecute || taint.Effect == v1.TaintEffectNoSchedule) {
						return false
					}
				}
				for _, cond := range n.Status.Conditions {
					if cond.Type == v1.NodeNetworkUnavailable && cond.Status != v1.ConditionFalse {
						return false
					}
					if cond.Type == v1.NodeReady && cond.Status == v1.ConditionTrue {
						seen[n.UID] = true
					}
				}
			}
		}
	}
	return len(seen) == len(list.Items)
}

func (r *round) cleanup(ctx context.Context) bool {
	ok := !r.uncertain
	for _, o := range r.receipts {
		opts := metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &o.uid}}
		var err error
		if o.service {
			err = r.api.Services(Namespace).Delete(ctx, o.name, opts)
		} else {
			err = r.api.Pods(Namespace).Delete(ctx, o.name, opts)
		}
		if err != nil && !apierrors.IsNotFound(err) {
			ok = false
		}
	}
	if !ok {
		return false
	}
	for _, o := range r.receipts {
		for {
			var err error
			if o.service {
				_, err = r.api.Services(Namespace).Get(ctx, o.name, metav1.GetOptions{})
			} else {
				_, err = r.api.Pods(Namespace).Get(ctx, o.name, metav1.GetOptions{})
			}
			if apierrors.IsNotFound(err) {
				break
			}
			if err != nil {
				return false
			}
			select {
			case <-ctx.Done():
				return false
			case <-time.After(time.Second):
			}
		}
	}
	return ok
}

func execute(ctx context.Context, api core.CoreV1Interface, system types.UID,
	report cluster.WorkloadReport) cluster.ProbeEvidence {
	return tracked(ctx, api, system, report, NewRound(), nil)
}

func NewRound() string {
	var id [16]byte
	_, _ = rand.Read(id[:])
	return hex.EncodeToString(id[:])
}

// Receipt is emitted synchronously before proceeding to another write.
type Receipt struct {
	Name    string
	UID     types.UID
	Service bool
}

func (r *round) persist() bool {
	last := r.receipts[len(r.receipts)-1]
	return r.journal == nil || r.journal(Receipt{last.name, last.uid, last.service}) == nil
}

func tracked(ctx context.Context, api core.CoreV1Interface, system types.UID, report cluster.WorkloadReport, id string, journal func(Receipt) error) cluster.ProbeEvidence {
	e := cluster.ProbeEvidence{Round: id, ClusterUID: report.ClusterUID, Version: report.Version, Members: report.ProbeMembers(), StartedAt: time.Now().UTC()}
	r := round{api: api, systemUID: system, report: report, evidence: &e, journal: journal}
	deadline, cancel := context.WithTimeout(ctx, 150*time.Second)
	defer cancel()
	e.Result = r.run(deadline)
	clean, stop := context.WithTimeout(context.WithoutCancel(ctx), 40*time.Second)
	defer stop()
	e.Cleaned = r.cleanup(clean)
	if !e.Cleaned && (e.Result == cluster.ProbePassed || e.Result == cluster.ProbeDegraded) {
		e.Result = "CleanupUnconfirmed"
	}
	e.FinishedAt = time.Now().UTC()
	return e
}
