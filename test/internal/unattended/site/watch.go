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
	"context"
	"path/filepath"
	"time"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
	"sigs.k8s.io/controller-runtime/pkg/client"
	strict "sigs.k8s.io/json"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	g "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	mt "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/maintenance"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

type observerPins struct{ Namespace, Name, UID, SystemUID, GatewayEvidenceUID, ProbeJournal string }
type visibility struct {
	run      *observationRun
	pins     observerPins
	first    map[string]ActionReceipt
	machines map[string]g.Evidence
	retired  map[string]ActionReceipt
	tasks    map[string]ActionReceipt
}

func (v *visibility) add(a ActionReceipt) error {
	if !compact(a.VM) || !compact(a.Task) || a.Version == "" || a.VisibleAt.IsZero() {
		return ErrObservation
	}
	if old, ok := v.first[a.Operation]; ok {
		old.VisibleAt, old.Version = a.VisibleAt, a.Version
		if old != a {
			return ErrChanged
		}
		return nil
	}
	for _, old := range v.first {
		if old.Task == a.Task {
			return ErrChanged
		}
	}
	v.first[a.Operation] = a
	return encodeFile(v.run.source, v.run.boot.Attempt+"."+a.Operation+".visible.json", a)
}

func (v *visibility) gateway(cm *core.ConfigMap, at time.Time) error {
	if cm.Name != g.EvidenceName || string(cm.UID) != v.pins.GatewayEvidenceUID || cm.Namespace != v.pins.Namespace || cm.DeletionTimestamp != nil {
		return ErrChanged
	}
	for id, text := range cm.Data {
		var e g.Evidence
		if extra, err := strict.UnmarshalStrict([]byte(text), &e); err != nil || len(extra) > 0 || !compact(id) || e.Create.ID != id {
			return ErrChanged
		}
		b := e.Create.Binding
		if err := v.scope(e); err != nil {
			return err
		}
		key := e.MachineInfrastructureUID
		if old, ok := v.machines[key]; ok && (old.Create != e.Create || old.RequestUID != e.RequestUID || old.InfrastructureUID != e.InfrastructureUID) {
			return ErrChanged
		}
		v.machines[key] = e
		if e.Outcome != c.Completed || e.RootUUID == "" {
			continue
		}
		a := ActionReceipt{Action: g.CreateVM, Operation: id, Task: e.TaskID, VM: b.VMUUID, Root: e.RootUUID, RequestUID: e.RequestUID, ClusterUID: b.ClusterUID, InfrastructureUID: e.InfrastructureUID, MachineUID: b.MachineUID, Account: e.Site.AccountUUID, Version: cm.ResourceVersion, VisibleAt: at}
		if err := v.add(a); err != nil {
			return err
		}
		if err := v.power(e, a); err != nil {
			return err
		}
		if e.Recycle != nil && e.Recycle.State == c.InRecycleBin {
			if e.Retirement == nil || e.Retirement.Operation.Binding != b || e.Retirement.Operation.ID != "retire-"+id || e.RootUUID != e.Recycle.RootVolumeUUID {
				return ErrChanged
			}
			a.Action, a.Operation, a.Task = g.RetireVM, e.Retirement.Operation.ID, ""
			if previous, ok := v.retired[key]; ok {
				previous.VisibleAt, previous.Version = a.VisibleAt, a.Version
				if previous != a {
					return ErrChanged
				}
			} else {
				v.retired[key] = a
				if err := v.join(key); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (v *visibility) power(e g.Evidence, a ActionReceipt) error {
	for _, p := range []g.PowerEvidence{e.Stop, e.Start} {
		if !p.Completed {
			continue
		}
		t := p.Target
		if t.Create != e.Create || t.RequestUID != e.RequestUID || !p.SessionRevoked || !compact(t.OperationID) ||
			(t.Action != g.StopVM || p.PowerState != "Stopped") && (t.Action != g.StartVM || p.PowerState != runningState) {
			return ErrChanged
		}
		a.Action, a.Task, a.Operation = t.Action, p.TaskID, t.OperationID
		if err := v.add(a); err != nil {
			return err
		}
	}

	return nil
}

func (v *visibility) join(uid string) error {
	prior, ok := v.retired[uid]
	task, other := v.tasks[uid]
	if !ok || !other {
		return nil
	}
	if task.Operation != prior.Operation || task.VM != prior.VM {
		return ErrChanged
	}
	prior.Task = task.Task
	return v.add(prior)
}

func (v *visibility) process(m watch.Event) error {
	at := time.Now().UTC()
	if m.Type != watch.Added && m.Type != watch.Modified && m.Type != watch.Deleted {
		return ErrObservation
	}
	switch obj := m.Object.(type) {
	case *core.ConfigMap:
		if m.Type == watch.Deleted {
			return ErrChanged
		}
		return v.gateway(obj, at)
	case *infra.ZStackMachine:
		if obj.Namespace != v.run.boot.Key.Namespace || v.run.cleanup.record(m.Type, obj, at) != nil {
			return ErrChanged
		}
		op := obj.Status.Operation
		if op == nil || op.Type != "Retire" || op.TaskID == "" {
			return nil
		}
		uid := string(obj.UID)
		receipt := ActionReceipt{Operation: op.ID, VM: obj.Status.VMUUID, Task: op.TaskID}
		if old, ok := v.tasks[uid]; ok && old != receipt {
			return ErrChanged
		}
		v.tasks[uid] = receipt
		return v.join(uid)
	default:
		return ErrChanged
	}
}

// Start at the original resource versions before exposing the application
// endpoint. A gap terminates the run. Never reconstruct an earlier visibility
// timestamp by listing the latest state after losing the watch.
func (r *observationRun) watch(ctx context.Context, cancel context.CancelFunc) (<-chan error, error) {
	root, err := openPrivate(filepath.Join(r.source.Name(), r.boot.Attempt+".observer"))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	v := visibility{run: r, first: map[string]ActionReceipt{}, machines: map[string]g.Evidence{}, retired: map[string]ActionReceipt{}, tasks: map[string]ActionReceipt{}}
	if receive(ctx, root, "observer.json", &v.pins) != nil {
		return nil, ErrObservation
	}
	r.probeJournal = v.pins.ProbeJournal
	r.maintenanceKey = client.ObjectKey{Namespace: v.pins.Namespace, Name: mt.LedgerName}
	var journal core.ConfigMap
	if r.api.Get(ctx, r.maintenanceKey, &journal) != nil || journal.DeletionTimestamp != nil || journal.UID == "" || len(journal.Data)+len(journal.BinaryData) != 0 {
		return nil, ErrObservation
	}
	r.maintenanceUID = string(journal.UID)
	var cms core.ConfigMapList
	var machines infra.ZStackMachineList
	api := r.api
	opts := []client.ListOption{client.InNamespace(v.pins.Namespace), client.MatchingFields{"metadata.name": g.EvidenceName}}
	tenant := client.InNamespace(r.boot.Key.Namespace)
	if api.List(ctx, &cms, opts...) != nil || len(cms.Items) != 1 || string(cms.Items[0].UID) != v.pins.GatewayEvidenceUID ||
		len(cms.Items[0].Data) != 0 || api.List(ctx, &machines, tenant) != nil || len(machines.Items) != 0 || cms.ResourceVersion == "" || machines.ResourceVersion == "" {
		return nil, ErrObservation
	}
	from := func(rv string) *client.ListOptions {
		return &client.ListOptions{Raw: &meta.ListOptions{ResourceVersion: rv, AllowWatchBookmarks: true}}
	}
	a := versionWatch{stream: "gateway", rv: cms.ResourceVersion, open: func(ctx context.Context, rv string) (watch.Interface, error) {
		return api.Watch(ctx, &core.ConfigMapList{}, append(opts, from(rv))...)
	}}
	b := versionWatch{stream: "machine", rv: machines.ResourceVersion, open: func(ctx context.Context, rv string) (watch.Interface, error) {
		return api.Watch(ctx, &infra.ZStackMachineList{}, tenant, from(rv))
	}}
	if a.start(ctx) != nil {
		return nil, ErrObservation
	}
	if b.start(ctx) != nil {
		a.Stop()
		return nil, ErrObservation
	}
	result := make(chan error, 1)
	go func() {
		result <- v.follow(ctx, cancel, &a, &b)
	}()
	return result, nil
}

func (v *visibility) follow(ctx context.Context, cancel context.CancelFunc, a, b *versionWatch) error {
	defer func() { a.Stop() }()
	defer func() { b.Stop() }()
	for {
		var current *versionWatch
		var event watch.Event
		var ok bool
		select {
		case <-ctx.Done():
			return ErrObservation
		case event, ok = <-a.ResultChan():
			current = a
		case event, ok = <-b.ResultChan():
			current = b
		}
		if err := current.consume(ctx, event, ok, v.process); err != nil {
			r := v.run
			r.cleanup.fail()
			if ctx.Err() == nil {
				reason := "InvalidEvent"
				switch {
				case !ok:
					reason = "StreamInterrupted"
				case event.Type == watch.Error:
					reason = "WatchError"
				case err == ErrChanged:
					reason = "EvidenceConflict"
				}
				_ = encodeFile(r.source, r.boot.Attempt+".watch-failed.json", struct {
					Stream, Reason string
					At             time.Time
					ActionsSeen    int
				}{current.stream, reason, time.Now().UTC(), len(v.first)})
			}
			cancel()
			return ErrObservation
		}
		if len(v.first) == 16 {
			v.run.actions = v.first
			return nil
		}
	}
}

func (v *visibility) scope(e g.Evidence) error {
	scope := e.Create.Binding.Scope
	binding := v.run.binding
	if scope != e.Site.Scope || scope.Namespace != v.run.boot.Key.Namespace || scope.ConnectionID != binding.IdentityUID ||
		string(scope.Platform) != binding.Connection.Platform || scope.Project != binding.Connection.Project || e.Site.AccountUUID != binding.Connection.AccountUUID ||
		!attemptID.MatchString(e.MachineInfrastructureUID) {
		return ErrChanged
	}
	return nil
}
