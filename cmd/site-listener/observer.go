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

package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	kube "sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/endpoint"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
)

const (
	ownershipName = "capz-address-ownership"
	policyName    = "capz-gateway-permits"
	records       = "records.json"
)

type observerConfig struct {
	SystemNamespace, Namespace, Control                       string
	Frontend                                                  lease.Frontend
	LedgerUID, IPAMUID, OwnershipUID, InventoryUID, PolicyUID types.UID
}

type observer struct {
	observerConfig
	api     kube.Client
	streams atomic.Int64

	// The directory lock serializes snapshot reads with closing. This lock
	// covers the gap between a snapshot and dialing either proxy leg.
	mu             sync.Mutex
	closingBinding lease.Binding
	routes         map[*route]struct{}
}

type route struct {
	pin     site
	in, out net.Conn
	cancel  context.CancelFunc
}

func (o *observer) track(r *route) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closingBinding == r.pin.Binding {
		return false
	}
	if o.routes == nil {
		o.routes = make(map[*route]struct{})
	}
	o.routes[r] = struct{}{}
	return true
}

func (o *observer) untrack(r *route) {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.routes, r)
}

func (o *observer) attach(r *route, out net.Conn) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closingBinding == r.pin.Binding {
		return false
	}
	r.out = out
	return true
}

// A deleted VM may never return a FIN. Only close streams of this exact
// site, and leave the count to the proxy defers. A subsequent observation
// must independently prove that no streams remain.
func (o *observer) drain(pin site) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.closingBinding = pin.Binding
	for r := range o.routes {
		if !reflect.DeepEqual(r.pin, pin) {
			continue
		}
		r.cancel()
		_ = r.in.Close()
		if r.out != nil {
			_ = r.out.Close()
		}
	}
}

func runObserved(d directory, input io.Reader) error {
	var cfg observerConfig
	raw, e := read(input, inputLimit)
	rc, err := rest.InClusterConfig()
	scheme := runtime.NewScheme()
	if e != nil || err != nil || decode(raw, &cfg) != nil || cfg.SystemNamespace == "" ||
		cfg.Namespace == "" || cfg.Namespace == cfg.SystemNamespace ||
		cfg.Frontend.Host == "" || cfg.Control == "" || core.AddToScheme(scheme) != nil ||
		capi.AddToScheme(scheme) != nil || infra.AddToScheme(scheme) != nil {
		return errRejected
	}
	rc.Timeout = 4 * time.Second
	k, err := kube.New(rc, kube.Options{Scheme: scheme})
	if err != nil {
		return errRejected
	}
	s := server{dir: d, observer: &observer{observerConfig: cfg, api: k}}
	return s.listen(cfg.Frontend.Host, cfg.Control)
}

func (o *observer) poll(ctx context.Context, d directory) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		bounded, cancel := context.WithTimeout(ctx, 10*time.Second)
		if o.publish(bounded, d) != nil {
			log.Print("AddressObservationUnavailable")
		}
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (o *observer) read(ctx context.Context, name string, uid types.UID, key string, out any) (*core.ConfigMap, error) {
	cm := &core.ConfigMap{}
	if uid == "" ||
		o.api.Get(ctx, kube.ObjectKey{Namespace: o.SystemNamespace, Name: name}, cm) != nil ||
		cm.UID != uid || cm.ResourceVersion == "" || cm.DeletionTimestamp != nil ||
		decode([]byte(cm.Data[key]), out) != nil {
		return nil, errRejected
	}
	return cm, nil
}

// Only the independent provider can assert exclusive use. A socket bind,
// an empty listener or a missing provider row cannot substitute for it.
func (o *observer) stock(ctx context.Context) (lease.Observation, error) {
	var reservations map[string]lease.Reservation
	var stock map[string]lease.Observation
	if _, e := o.read(ctx, lease.IPAMName, o.IPAMUID, records, &reservations); e != nil {
		return lease.Observation{}, e
	}
	if _, e := o.read(ctx, ownershipName, o.OwnershipUID, records, &stock); e != nil {
		return lease.Observation{}, e
	}
	f := o.Frontend
	r, v := reservations[f.Host], stock[f.Host]
	now := time.Now().UTC()
	if r.Frontend != f || r.Revision == "" || !r.Exclusive || !r.DelegateMembers ||
		!r.PassThrough || !r.RoutesVerified || r.IPSAN != r.Host || !now.Before(r.ValidUntil) ||
		v.Frontend != f || !v.NoOtherUsers || v.Revision == "" ||
		v.ReservationRevision != r.Revision || !v.PublishersAbsent || v.Publisher != (lease.Binding{}) ||
		v.Fenced != (lease.Binding{}) || v.ObservedAt.IsZero() || v.ObservedAt.After(now) || !now.Before(v.ValidUntil) {
		return lease.Observation{}, errRejected
	}
	if v.ValidUntil.After(r.ValidUntil) {
		v.ValidUntil = r.ValidUntil
	}
	return v, nil
}

func (o *observer) hold(ctx context.Context, revision string) (lease.Lease, error) {
	m := lease.Manager{Reader: o.api, SystemNamespace: o.SystemNamespace}
	l, e := m.HoldFor(ctx, o.LedgerUID, o.Frontend)
	if e != nil || l.RequestUID != "" && (l.Namespace != o.Namespace || l.ReservationRevision != revision) {
		return lease.Lease{}, errRejected
	}
	return l, nil
}

func (o *observer) local(p site) bool {
	l := lease.Lease{Frontend: o.Frontend, Binding: p.Binding, Namespace: o.Namespace}
	return p.Target == l.Target() && p.AccountUUID == l.AccountUUID && p.Control == o.Control
}

// Read the issuer directly. A stale mount cannot reopen a withdrawn permit.
func (o *observer) projection(ctx context.Context, l lease.Lease) (site, policy, error) {
	var entries []endpoint.Projection
	if _, e := o.read(ctx, policyName, o.PolicyUID, endpoint.ProjectionKey, &entries); e != nil ||
		entries == nil {
		return site{}, policy{}, errRejected
	}
	f := o.Frontend
	src := projectionSource{Control: o.Control, Address: f.Host, AccountUUID: f.AccountUUID,
		FrontendID: f.FrontendID, ListenerID: f.ListenerID}
	var matching []endpoint.Projection
	for _, row := range entries {
		if row.Delegation == nil {
			continue
		}
		t := row.Delegation.Grant.Target
		if t.Address == f.Host || t.ReservationID == f.ReservationID ||
			t.ListenerID == f.ListenerID && t.FrontendID == f.FrontendID {
			if t != l.Target() || row.Binding != l.Binding ||
				row.Delegation.ReservationRevision != l.ReservationRevision {
				return site{}, policy{}, errRejected
			}
			matching = append(matching, row)
		}
	}
	if len(matching) == 0 {
		return site{}, policy{}, nil
	}
	return src.selectPin(matching)
}

func (o *observer) current(ctx context.Context, pin site, p policy) bool {
	v, e := o.stock(ctx)
	if e != nil || v.ReservationRevision != pin.ReservationRevision {
		return false
	}
	l, e := o.hold(ctx, v.ReservationRevision)
	if e != nil || l.Binding != pin.Binding {
		return false
	}
	live, permit, e := o.projection(ctx, l)
	return e == nil && reflect.DeepEqual(live, pin) && permit == p
}

func (o *observer) closing(ctx context.Context, l lease.Lease) (bool, error) {
	if l.RequestUID == "" {
		return false, nil
	}
	var req infra.ZStackClusterRequest
	key := kube.ObjectKey{Namespace: l.Namespace, Name: l.Name}
	if o.api.Get(ctx, key, &req) != nil || req.UID != l.RequestUID ||
		!slices.Contains(req.Finalizers, infra.RequestFinalizer) {
		return false, errRejected
	}
	if req.DeletionTimestamp == nil {
		return false, nil
	}
	for _, obj := range []kube.Object{&capi.Cluster{}, &infra.ZStackCluster{}} {
		e := o.api.Get(ctx, key, obj)
		if e == nil {
			return false, nil
		}
		if !apierrors.IsNotFound(e) {
			return false, errRejected
		}
	}
	return true, nil
}

func (o *observer) publish(ctx context.Context, d directory) error {
	var rows map[string]lease.Observation
	cm, e := o.read(ctx, lease.ProviderName, o.InventoryUID, records, &rows)
	if e != nil || rows == nil {
		return errRejected
	}
	v, e := o.stock(ctx)
	if e != nil {
		return e
	}
	l, e := o.hold(ctx, v.ReservationRevision)
	if e != nil {
		return e
	}
	closing, e := o.closing(ctx, l)
	if e != nil {
		return e
	}
	pin, _, e := o.projection(ctx, l)
	if e != nil || closing && pin.Control != "" {
		return errRejected
	}
	if e = o.inspect(d, pin, l, closing, &v); e != nil {
		return e
	}
	if fresh, e := o.hold(ctx, v.ReservationRevision); e != nil || fresh != l {
		return errRejected
	}
	if checked, e := o.stock(ctx); e != nil || checked.Revision != v.Revision ||
		checked.ReservationRevision != v.ReservationRevision || checked.ValidUntil != v.ValidUntil {
		return errRejected
	}
	v.Revision = rand.Text()
	v.ObservedAt = time.Now().UTC()
	if !v.ObservedAt.Before(v.ValidUntil) {
		return errRejected
	}
	if maxUntil := v.ObservedAt.Add(20 * time.Second); v.ValidUntil.After(maxUntil) {
		v.ValidUntil = maxUntil
	}
	rows[v.Host] = v
	raw, e := json.Marshal(rows)
	if e != nil {
		return errRejected
	}
	patch := kube.MergeFromWithOptions(cm.DeepCopy(), kube.MergeFromWithOptimisticLock{})
	cm.Data[records] = string(raw)
	return o.api.Patch(ctx, cm, patch)
}

// The socket is already bound by this process. Fence under the same lock
// as member writes. Count traffic before each route reads its snapshot.
func (o *observer) inspect(d directory, pin site, l lease.Lease, closing bool, v *lease.Observation) error {
	if _, err := os.Lstat(filepath.Join(string(d), "projection.guard")); os.IsNotExist(err) {
		ready := filepath.Join(string(d), "bootstrap.ready")
		b, e := private(ready, inputLimit)
		if e != nil || string(b) != string(o.InventoryUID) {
			return errRejected
		}
		if _, err = os.Lstat(filepath.Join(string(d), stateFile)); !os.IsNotExist(err) {
			return errRejected
		}
		if pin.Control == "" {
			if closing {
				v.Fenced = l.Binding
			}
			return nil
		}
		if os.Remove(ready) != nil || (projectionSource{}).initialize(d, pin) != nil {
			return errRejected
		}
	} else if err != nil {
		return errRejected
	}
	return d.transaction(false, func(st *state) (bool, error) {
		if !o.local(st.Site) {
			return false, errRejected
		}
		if st.Fenced {
			return afterFence(st, pin, l, closing, v)
		}
		if st.Site.Binding != l.Binding || st.Site.ReservationRevision != l.ReservationRevision ||
			pin.Control != "" && !reflect.DeepEqual(pin, st.Site) {
			return false, errRejected
		}
		if !closing {
			v.PublishersAbsent = false
			v.Publisher = st.Site.Binding
			return false, nil
		}
		if len(st.Members) != 0 || pin.Control != "" {
			return false, errRejected
		}
		for _, g := range st.Grants {
			if g.replacing() {
				return false, errRejected
			}
		}
		if o.streams.Load() != 0 {
			o.drain(st.Site)
			return false, errRejected
		}
		if st.replace([]policy{}) != nil {
			return false, errRejected
		}
		st.Fenced = true
		st.Revision = rand.Text()
		v.Fenced = l.Binding
		return true, nil
	})
}

// A new site assignment is possible only after the old writer fence
// was durably committed and its ledger entry is gone.
func afterFence(st *state, pin site, l lease.Lease, closing bool, v *lease.Observation) (bool, error) {

	if len(st.Members) != 0 || st.Site.Binding.RequestUID == l.RequestUID && (!closing ||
		st.Site.Binding != l.Binding || st.Site.ReservationRevision != l.ReservationRevision) {
		return false, errRejected
	}
	if pin.Control == "" {
		if closing {
			v.Fenced = l.Binding
		}
		return false, nil
	}
	if st.Site.Binding.ClusterUID == pin.Binding.ClusterUID ||
		st.Site.Binding.InfrastructureUID == pin.Binding.InfrastructureUID {
		return false, errRejected
	}
	*st = state{Site: pin, Revision: rand.Text(), Members: []cloud.Member{}, Grants: map[string]entry{}}
	v.PublishersAbsent = false
	v.Publisher = pin.Binding
	return true, nil
}
