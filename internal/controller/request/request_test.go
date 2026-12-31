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

package request

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/metrics/server"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	flow "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
)

type trialFlow struct {
	advance func(approval.Target, int64) (flow.Progress, error)
	cancel  func(approval.Target) (flow.Progress, error)
}

func (f trialFlow) Advance(_ context.Context, t approval.Target, generation int64) (flow.Progress, error) {
	return f.advance(t, generation)
}
func (f trialFlow) Cancel(_ context.Context, t approval.Target) (flow.Progress, error) {
	return f.cancel(t)
}

func TestRequestFencing(t *testing.T) {
	g := NewWithT(t)
	ctx := t.Context()
	scheme := runtime.NewScheme()
	g.Expect(clientgoscheme.AddToScheme(scheme)).To(Succeed())
	g.Expect(infra.AddToScheme(scheme)).To(Succeed())
	env := envtest.Environment{Scheme: scheme, UseExistingCluster: new(false), CRDDirectoryPaths: []string{"../../../config/crd/bases"}, ErrorIfCRDPathMissing: true}
	cfg, err := env.Start()
	g.Expect(err).NotTo(HaveOccurred())
	t.Cleanup(func() { g.Expect(env.Stop()).To(Succeed()) })
	k8sClient, err := client.New(cfg, client.Options{Scheme: scheme})
	g.Expect(err).NotTo(HaveOccurred())
	obj := &infra.ZStackClusterRequest{ObjectMeta: meta.ObjectMeta{Namespace: meta.NamespaceDefault, GenerateName: "request-"}, Spec: infra.ZStackClusterRequestSpec{
		IdentityRef: "identity", PolicyRef: "policy", KubernetesVersion: "v1.37.0", ControlPlaneReplicas: 1, WorkerReplicas: 2,
	}}
	obj.Annotations = map[string]string{infra.RequestOwnerAnnotation: `{"principal":"owner","principalUID":"original","connectionID":"site","policyUID":"policy"}`}
	g.Expect(k8sClient.Create(ctx, obj)).To(Succeed())
	key := client.ObjectKeyFromObject(obj)
	target := approval.Target{Key: key, UID: obj.UID}
	owner, err := webhook.ReadRequestOwner(obj)
	g.Expect(err).NotTo(HaveOccurred())
	wrong := owner
	wrong.PrincipalUID = "other"
	for _, r := range []Reconciler{{API: k8sClient, Flow: trialFlow{}, Namespace: "another", Owner: owner}, {API: k8sClient, Flow: trialFlow{}, Namespace: meta.NamespaceDefault, Owner: wrong}} {
		_, err = r.Reconcile(ctx, ctrl.Request{NamespacedName: key})
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(k8sClient.Get(ctx, key, obj)).To(Succeed())
		g.Expect(obj.Finalizers).To(BeEmpty())
	}
	run := func(f trialFlow) {
		r := Reconciler{API: k8sClient, Flow: f, Namespace: meta.NamespaceDefault, Owner: owner}
		_, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: key})
		g.Expect(err).NotTo(HaveOccurred())
		obj = &infra.ZStackClusterRequest{}
		g.Expect(k8sClient.Get(ctx, key, obj)).To(Succeed())
	}
	run(trialFlow{})
	g.Expect(obj.Finalizers).To(Equal([]string{infra.RequestFinalizer}))
	p := flow.Progress{Stage: flow.Delivered, ClusterUID: "cluster", InfrastructureUID: "infra"}
	run(trialFlow{advance: func(t approval.Target, generation int64) (flow.Progress, error) {
		g.Expect(t).To(Equal(target))
		g.Expect(generation).To(Equal(obj.Generation))
		return p, errors.New("synthetic input must stay private")
	}})
	g.Expect(obj.Status.Reason).To(Equal("Unverified"))
	run(trialFlow{advance: func(approval.Target, int64) (flow.Progress, error) {
		return flow.Progress{}, errors.Join(approval.ErrEvidence, errors.New("private"))
	}})
	g.Expect(obj.Status.Reason).To(Equal("UnverifiedSiteEvidence"))
	run(trialFlow{advance: func(approval.Target, int64) (flow.Progress, error) { return p, nil }})
	g.Expect(obj.Status.Phase).To(Equal("Ready"))
	obj.Spec.WorkerReplicas = 1
	g.Expect(k8sClient.Update(ctx, obj)).To(Succeed())
	run(trialFlow{advance: func(approval.Target, int64) (flow.Progress, error) { return p, nil }})
	g.Expect(obj.Status.Phase).To(Equal("Degraded"))
	run(trialFlow{advance: func(approval.Target, int64) (flow.Progress, error) {
		old := p
		old.ClusterUID = "replacement"
		return old, nil
	}})
	g.Expect(obj.Status.Phase).To(Equal("Blocked"))
	g.Expect(obj.Status.ClusterUID).To(Equal("cluster"))
	run(trialFlow{advance: func(approval.Target, int64) (flow.Progress, error) {
		g.Expect(k8sClient.Delete(ctx, obj)).To(Succeed())
		return p, nil
	}})
	g.Expect(obj.Status.Phase).To(Equal("Blocked"))
	run(trialFlow{cancel: func(t approval.Target) (flow.Progress, error) {
		g.Expect(t).To(Equal(target))
		return flow.Progress{Stage: flow.Cancelling}, nil
	}})
	g.Expect(obj.Status.Phase).To(Equal("Deleting"))
	obj.Finalizers = nil
	g.Expect(k8sClient.Update(ctx, obj)).To(Succeed())
	checkHandover(t, cfg, scheme, k8sClient, obj.Spec, owner, obj.Annotations)
}

func checkHandover(t *testing.T, cfg *rest.Config, scheme *runtime.Scheme, api client.Client, spec infra.ZStackClusterRequestSpec, owner webhook.RequestOwner, annotations map[string]string) {
	t.Helper()
	g := NewWithT(t)
	obj := &infra.ZStackClusterRequest{ObjectMeta: meta.ObjectMeta{Namespace: meta.NamespaceDefault, GenerateName: "handover-", Annotations: annotations}, Spec: spec}
	g.Expect(api.Create(t.Context(), obj)).To(Succeed())
	var calls [2]atomic.Int32
	var cancels [2]context.CancelFunc
	start := func(i int) {
		lease, renew, retry := 5*time.Second, 3*time.Second, 500*time.Millisecond
		skip := true
		m, err := ctrl.NewManager(cfg, ctrl.Options{Scheme: scheme, Metrics: server.Options{BindAddress: "0"}, HealthProbeBindAddress: "0", LeaderElection: true, LeaderElectionNamespace: meta.NamespaceDefault, LeaderElectionID: "capz-request", LeaderElectionReleaseOnCancel: true, LeaseDuration: &lease, RenewDeadline: &renew, RetryPeriod: &retry, Controller: config.Controller{SkipNameValidation: &skip}})
		g.Expect(err).NotTo(HaveOccurred())
		r := Reconciler{API: api, Namespace: meta.NamespaceDefault, Owner: owner, Flow: trialFlow{advance: func(target approval.Target, generation int64) (flow.Progress, error) {
			if target.UID == obj.UID && generation == obj.Generation {
				calls[i].Add(1)
			}
			return flow.Progress{Stage: flow.Registered, ClusterUID: "cluster", InfrastructureUID: "infra"}, nil
		}}}
		g.Expect(r.SetupWithManager(m)).To(Succeed())
		ctx, cancel := context.WithCancel(t.Context())
		cancels[i] = cancel
		done := make(chan error, 1)
		go func() { done <- m.Start(ctx) }()
		t.Cleanup(func() { cancel(); g.Eventually(done, 15*time.Second).Should(Receive(BeNil())) })
	}
	start(0)
	g.Eventually(calls[0].Load, 20*time.Second).Should(BeNumerically(">", 0))
	start(1)
	g.Consistently(calls[1].Load, time.Second).Should(Equal(int32(0)))
	cancels[0]()
	g.Eventually(calls[1].Load, 20*time.Second).Should(BeNumerically(">", 0))
	var current infra.ZStackClusterRequest
	g.Expect(api.Get(t.Context(), client.ObjectKeyFromObject(obj), &current)).To(Succeed())
	g.Expect(current.Finalizers).To(Equal([]string{infra.RequestFinalizer}))
	g.Expect(current.Status.ClusterUID).To(BeEquivalentTo("cluster"))
}
