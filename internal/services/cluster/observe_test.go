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

package cluster

import (
	"context"
	"errors"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
)

type observerFixture struct {
	c.Compute
	scope  c.Scope
	owner  *clusterv1.Cluster
	infra  *infrav1.ZStackCluster
	result network.Result
	calls  int
	err    error
}

func newObservation() *observerFixture {
	scope := c.Scope{Namespace: "ns", Platform: c.Cloud, Project: "project", ConnectionID: "original"}
	return &observerFixture{scope: scope, owner: &clusterv1.Cluster{ObjectMeta: metav1.ObjectMeta{UID: "owner", Namespace: scope.Namespace}},
		infra: &infrav1.ZStackCluster{ObjectMeta: metav1.ObjectMeta{Namespace: scope.Namespace},
			Spec: infrav1.ZStackClusterSpec{Platform: infrav1.PlatformCloud, Project: scope.Project, NetworkID: "network", ConnectionSecret: "login", EndpointPolicy: infrav1.EndpointManaged}},
		result: network.Result{ReservationID: "reserved", Endpoint: clusterv1.APIEndpoint{Host: "192.0.2.8", Port: 6443}}}
}

func (f *observerFixture) WithSession(ctx context.Context, req identity.Request, dispatch func(context.Context, c.Compute)) error {
	f.calls++
	if req.Bound == nil || *req.Bound != f.scope || req.ConnectionSecret.Name != f.infra.Spec.ConnectionSecret || req.NetworkID != f.infra.Spec.NetworkID {
		return identity.ErrBindingImmutable
	}
	dispatch(ctx, f)
	return f.err
}

func (f *observerFixture) Preflight(_ context.Context, k network.Key) network.Result {
	if k.Scope != f.scope || k.ClusterUID != string(f.owner.UID) || k.NetworkID != f.infra.Spec.NetworkID {
		return network.Result{}
	}
	return f.result
}

func (f *observerFixture) observe(ctx context.Context) Observation {
	observer := Observer{Sessions: f, Authorize: func(context.Context, identity.Request) (identity.Registration, error) {
		return identity.Registration{Scope: f.scope}, nil
	}}
	return observer.Observe(ctx, f.owner, f.infra)
}

func TestDurableScope(t *testing.T) {
	for label, mutate := range map[string]func(*observerFixture){
		"new-connection": func(f *observerFixture) { f.scope.ConnectionID = "replacement" },
		"new-network":    func(f *observerFixture) { f.infra.Spec.NetworkID = "other" },
		"new-owner":      func(f *observerFixture) { f.owner.UID = "replacement" },
		"malformed":      func(f *observerFixture) { f.infra.Annotations[infrav1.ClusterBindingAnnotation] = "bad" },
		"removed":        func(f *observerFixture) { f.infra.Annotations = nil },
	} {
		t.Run(label, func(t *testing.T) {
			f := newObservation()
			observed := f.observe(t.Context())
			if observed.Binding == nil {
				t.Fatal("no reservation")
			}
			raw, err := observed.Binding.Encode()
			if err != nil {
				t.Fatal(err)
			}
			f.infra.Annotations = map[string]string{infrav1.ClusterBindingAnnotation: raw}
			f.infra.Spec.ControlPlaneEndpoint = &observed.Binding.Endpoint
			mutate(f)
			got := f.observe(t.Context())
			if got.Binding != nil || got.Reason != conflict || f.calls != 1 {
				t.Error("rebound cluster")
			}
		})
	}
}

func TestFailedObservationsDoNotPublish(t *testing.T) {
	f := newObservation()
	if (Observer{}).Observe(t.Context(), f.owner, f.infra).Binding != nil {
		t.Fatal("unconfigured controller published an endpoint")
	}
	f.err = errors.New("private server error")
	if got := f.observe(t.Context()); got.Binding != nil || got.Reason != unavailable {
		t.Fatal("untrusted error or stale observation escaped")
	}
	f.err = identity.ErrTLSUntrusted
	if got := f.observe(t.Context()); got.Binding != nil || got.Reason != identity.ErrTLSUntrusted.Error() {
		t.Fatal("lost TLS failure")
	}
	f.err = nil
	f.result = network.Result{Reason: "private response", Failure: c.Timeout, Recheck: true}
	if got := f.observe(t.Context()); got.Binding != nil || !got.Recheck || got.Reason != "NetworkPreflightFailed" {
		t.Fatal("lost retry boundary")
	}
}

func TestRegistrationRequiredBeforeSession(t *testing.T) {
	f := newObservation()
	observer := Observer{Sessions: f, Authorize: func(context.Context, identity.Request) (identity.Registration, error) {
		t.Fatal("attempted authorization before registration")
		return identity.Registration{}, identity.ErrAccessDenied
	}, CheckCluster: func(context.Context, *clusterv1.Cluster, *infrav1.ZStackCluster) (context.Context, error) {
		return nil, errors.New("sensitive registration detail")
	}}
	result := observer.Observe(t.Context(), f.owner, f.infra)
	if result.Binding != nil || result.Reason != "AccessDenied" || !result.Recheck || f.calls != 0 {
		t.Fatal("did not safely defer unregistered cluster")
	}
}
