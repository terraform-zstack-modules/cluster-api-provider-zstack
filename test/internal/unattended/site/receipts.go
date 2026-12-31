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

package site

import (
	"errors"
	"strings"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
	mt "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/maintenance"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/controller"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

// CleanupRead preserves the first receipt of the verified audit and its later
// readback. It never contains an audit identifier, guest data or credentials.
type CleanupRead struct {
	VM, Node, Machine, InfrastructureUID, Name, Namespace         string
	Receipt, Version, LiveVersion, Reason, LiveStatus, LiveReason string
	Generation                                                    int64
	Transition, Observed, Verified, LiveTransition, Checked       time.Time
}

var errReceiptPending = errors.New("waiting for cleanup receipt readback")

type receiptWatch struct {
	mu       sync.Mutex
	machines map[string]*machineTrace
	broken   bool
}

type machineTrace struct {
	name, vm, node, version string
	retired                 bool
	history                 []CleanupRead
	first                   CleanupRead
	expiredAt, expiredSeen  time.Time
	expiredRV               string
	verified                time.Time
}

func (w *receiptWatch) fail() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.broken = true
}

// A UID must begin with Added in the tenant watch started from an empty list.
// Keep retired entries as tombstones, including during ordinary scale down.
func (w *receiptWatch) record(kind watch.EventType, z *infra.ZStackMachine, at time.Time) (err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	defer func() {
		if err != nil {
			w.broken = true
		}
	}()
	if w.broken || z.UID == "" || z.Name == "" || z.ResourceVersion == "" || z.Generation < 1 {
		return ErrChanged
	}
	if w.machines == nil {
		w.machines = make(map[string]*machineTrace)
	}
	uid := string(z.UID)
	x := w.machines[uid]
	if kind == watch.Added {
		if x != nil {
			return ErrChanged
		}
		x = &machineTrace{name: z.Name}
		w.machines[uid] = x
	}
	if x == nil || x.retired || x.name != z.Name {
		return ErrChanged
	}
	node := z.Annotations[infra.NodeUIDAnnotation]
	id := z.Status.VMUUID
	for _, old := range w.machines {
		if old != x && (old.name == z.Name || node != "" && old.node == node || id != "" && old.vm == id) {
			return ErrChanged
		}
	}
	x.version = z.ResourceVersion
	if z.DeletionTimestamp != nil || kind == watch.Deleted {
		x.retired = kind == watch.Deleted
		return nil
	}
	if x.vm != "" && id != x.vm || x.node != "" && node != x.node {
		return ErrChanged
	}
	x.vm, x.node = id, node
	return x.condition(z, at)
}

func cleanupCondition(z *infra.ZStackMachine) (*metav1.Condition, error) {
	var found *metav1.Condition
	for i := range z.Status.Conditions {
		c := &z.Status.Conditions[i]
		if c.Type != controller.BootstrapCleanupComplete {
			continue
		}
		if found != nil {
			return nil, ErrChanged
		}
		found = c
	}
	return found, nil
}

func (x *machineTrace) condition(z *infra.ZStackMachine, at time.Time) error {
	c, err := cleanupCondition(z)
	if err != nil {
		return err
	}
	if x.first.Version != "" {
		if c == nil {
			return ErrChanged
		}
		if !x.expiredAt.IsZero() && c.Status == metav1.ConditionTrue {
			if err := x.next(z, c, at); err != nil {
				return err
			}
		} else {
			if !x.first.matches(z, c) {
				return ErrChanged
			}
			if c.Status == metav1.ConditionUnknown {
				if x.expiredAt.IsZero() {
					x.expiredAt, x.expiredSeen, x.expiredRV = c.LastTransitionTime.UTC(), at, z.ResourceVersion
				} else if !x.expiredAt.Equal(c.LastTransitionTime.Time) {
					return ErrChanged
				}
			}
			return nil
		}
	}
	if c == nil {
		return nil
	}
	if c.Reason == vm.CleanupFailed || c.Reason == vm.IsolationFailed {
		return ErrChanged
	}
	if c.Status != metav1.ConditionTrue {
		return nil
	}
	if c.Reason != vm.CleanupConfirmed || c.ObservedGeneration != z.Generation || c.LastTransitionTime.IsZero() ||
		!compact(x.vm) || x.node == "" || !strings.HasPrefix(c.Message, "Receipt ") || !digest.MatchString(strings.TrimPrefix(c.Message, "Receipt ")) {
		return ErrChanged
	}
	x.first = CleanupRead{VM: x.vm, Node: x.node, InfrastructureUID: string(z.UID), Name: z.Name, Namespace: z.Namespace,
		Version: z.ResourceVersion, Generation: z.Generation, Receipt: c.Message, Reason: c.Reason,
		Transition: c.LastTransitionTime.UTC(), Observed: at}
	return nil
}

// Another publication can replace an expired collection before the
// controller signs off. Overlap, replay or renewal after sign-off fails.
func (x *machineTrace) next(z *infra.ZStackMachine, c *metav1.Condition, at time.Time) error {
	r := x.first
	if !x.verified.IsZero() || z.Generation != r.Generation || !c.LastTransitionTime.After(x.expiredAt) ||
		x.expiredSeen.Before(r.Observed) || at.Before(x.expiredSeen) || c.Message == r.Receipt ||
		r.Transition.After(r.Observed) || x.expiredAt.After(x.expiredSeen) || x.expiredRV == r.Version || z.ResourceVersion == x.expiredRV {
		return ErrChanged
	}
	for _, old := range x.history {
		if old.Receipt == c.Message {
			return ErrChanged
		}
	}
	r.LiveTransition, r.LiveVersion, r.Checked = x.expiredAt, x.expiredRV, x.expiredSeen
	r.LiveReason, r.LiveStatus = vm.CleanupUnverified, string(metav1.ConditionUnknown)
	x.history = append(x.history, r)
	x.expiredAt, x.expiredSeen, x.expiredRV = time.Time{}, time.Time{}, ""
	return nil
}

// Only prior, superseded observations are included here. Their Verified
// field is deliberately unset. The accepted receipt lives in receipts.json.
func (w *receiptWatch) prior(r CleanupRead) []CleanupRead {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.machines[r.InfrastructureUID].history
}

func (r CleanupRead) matches(z *infra.ZStackMachine, c *metav1.Condition) bool {
	if c.ObservedGeneration != r.Generation || z.Generation != r.Generation || r.VM != z.Status.VMUUID ||
		r.InfrastructureUID != string(z.UID) || z.Name != r.Name || z.Namespace != r.Namespace || r.Node != z.Annotations[infra.NodeUIDAnnotation] {
		return false
	}
	switch c.Status {
	case metav1.ConditionTrue:
		return c.Reason == vm.CleanupConfirmed && c.Message == r.Receipt && c.LastTransitionTime.Time.Equal(r.Transition)
	case metav1.ConditionUnknown:
		return c.Reason == vm.CleanupUnverified && c.LastTransitionTime.After(r.Transition)
	default:
		return false
	}
}

// A List can see a new signature while the watch is resuming at its
// previous cursor. Only the matching watch event can timestamp it.
func (x *machineTrace) awaiting(z *infra.ZStackMachine, c *metav1.Condition, j mt.Record, receipt string) bool {
	node := z.Annotations[infra.NodeUIDAnnotation]
	if z.ResourceVersion == "" || z.ResourceVersion == "0" || z.Name != x.name ||
		node == "" || node != string(j.Original.Subject.NodeUID) || z.Generation < 1 ||
		c.LastTransitionTime.Time.Before(j.Running.Truncate(time.Second)) ||
		x.node != "" && x.node != node || x.vm != "" && x.vm != z.Status.VMUUID ||
		x.first.Version != "" && z.Generation != x.first.Generation ||
		!x.verified.IsZero() && (!x.verified.Equal(j.Verified) || x.first.Receipt != receipt) ||
		c.ObservedGeneration != z.Generation || c.LastTransitionTime.IsZero() {
		return false
	}
	switch c.Status {
	case metav1.ConditionTrue:
		return c.Reason == vm.CleanupConfirmed && c.Message == receipt && !c.LastTransitionTime.After(j.Verified)
	case metav1.ConditionUnknown:
		return c.Reason == vm.CleanupUnverified && c.LastTransitionTime.After(j.Verified)
	default:
		return false
	}
}

func (w *receiptWatch) confirm(member cluster.MemberStatus, z *infra.ZStackMachine, j mt.Record, now time.Time) (CleanupRead, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.broken || z == nil || z.DeletionTimestamp != nil || client.ObjectKeyFromObject(z) != j.Original.Infrastructure ||
		j.Phase != mt.Complete || !j.Valid() || !sameMachine(member, z, j) {
		return CleanupRead{}, ErrObservation
	}
	x := w.machines[string(z.UID)]
	if x == nil || x.retired {
		return CleanupRead{}, ErrObservation
	}
	c, err := cleanupCondition(z)
	receipt := controller.CleanupReceipt(z.UID, member.NodeUID, j.AfterAudit)
	if err != nil || c == nil || receipt == "" {
		return CleanupRead{}, ErrObservation
	}
	if x.version != z.ResourceVersion {
		if !x.awaiting(z, c, j, receipt) {
			return CleanupRead{}, ErrObservation
		}
		return CleanupRead{}, errReceiptPending
	}
	r := x.first
	if r.Version == "" || !r.matches(z, c) || r.Receipt != receipt {
		return CleanupRead{}, ErrObservation
	}
	r.Machine, r.Verified = string(member.MachineUID), j.Verified.UTC()
	r.LiveVersion, r.LiveTransition, r.Checked = z.ResourceVersion, c.LastTransitionTime.UTC(), now
	r.LiveStatus, r.LiveReason = string(c.Status), c.Reason
	if err = r.timeOrder(j.Running); err != nil {
		return CleanupRead{}, err
	}
	if !x.expiredAt.IsZero() && (c.Status != metav1.ConditionUnknown || !x.expiredAt.Equal(r.LiveTransition)) ||
		x.expiredAt.IsZero() && c.Status != metav1.ConditionTrue {
		return CleanupRead{}, ErrChanged
	}
	if !x.verified.IsZero() && !x.verified.Equal(r.Verified) {
		return CleanupRead{}, ErrChanged
	}
	x.verified = r.Verified
	return r, nil
}

func sameMachine(m cluster.MemberStatus, z *infra.ZStackMachine, j mt.Record) bool {
	s := j.Original.Subject
	b := s.Delivery.Create.Binding
	return z.UID == s.MachineInfrastructureUID && z.Status.VMUUID == b.VMUUID && b.MachineUID == string(m.MachineUID) &&
		s.NodeUID == m.NodeUID && m.ControlPlane == j.SingleControlPlane
}

func (r CleanupRead) timeOrder(running time.Time) error {
	// metav1.Time condition transitions have second resolution. The witness
	// and journal can arrive in either order, but not from different boots.
	if r.Transition.Before(running.Truncate(time.Second)) || r.Transition.After(r.Verified) ||
		r.Transition.After(r.Observed) || r.Observed.After(r.Checked) || r.Verified.After(r.Checked) ||
		r.LiveTransition.After(r.Checked) || r.Verified.Sub(r.Transition) >= wire.MaxAge+time.Second {
		return ErrObservation
	}
	if r.LiveStatus == string(metav1.ConditionUnknown) {
		if !r.LiveTransition.After(r.Verified) {
			return ErrObservation
		}
		if r.Checked.Before(r.Verified.Add(wire.MaxAge)) {
			return errReceiptPending
		}
	}
	return nil
}
