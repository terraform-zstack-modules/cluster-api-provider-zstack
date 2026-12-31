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

package controller

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
)

// The API server, Secrets, identity pool and owner links are real. The cloud
// session only allows capability and reservation reads; all writes would panic.
type clusterSession struct {
	c.Compute
	result      network.Result
	expected    network.Key
	logins      int
	duringCheck func()
}

func (*clusterSession) Revoke(context.Context) error { return nil }
func (s *clusterSession) Capabilities(_ context.Context, scope c.Scope, id string) (c.Capabilities, c.Reason) {
	grants := map[c.Permission]c.Decision{}
	for _, p := range []c.Permission{c.ScopeRead, c.CatalogUse, c.BootstrapDeliver, c.VMCreate, c.OperationRead, c.VMRetire} {
		grants[p] = c.Allowed
	}
	return c.Capabilities{Scope: scope, NetworkID: id, Permissions: grants, Network: c.Allowed, BootstrapDelivery: c.Allowed, MaxBootstrapBytes: 512}, c.NoFailure
}

func (s *clusterSession) Preflight(_ context.Context, key network.Key) network.Result {
	Expect(key).To(Equal(s.expected))
	if s.duringCheck != nil {
		s.duringCheck()
	}
	return s.result
}

type clusterCase struct {
	infra        *infrav1.ZStackCluster
	owner        *clusterv1.Cluster
	req          ctrl.Request
	reconciler   *ZStackClusterReconciler
	session      *clusterSession
	registration identity.Registration
}

func newClusterCase(policy infrav1.EndpointPolicy) *clusterCase {
	GinkgoHelper()
	h := &clusterCase{}
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	DeferCleanup(srv.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	secret := &corev1.Secret{ObjectMeta: testMeta(), Data: map[string][]byte{"credentials": []byte("synthetic")}}
	trust := &corev1.Secret{ObjectMeta: testMeta(), Data: map[string][]byte{"ca.crt": ca}}
	persist(trust)
	persist(secret)
	h.infra = &infrav1.ZStackCluster{ObjectMeta: testMeta(), Spec: clusterSpec(policy)}
	h.infra.Spec.ConnectionSecret = secret.Name
	persist(h.infra)
	h.req = ctrl.Request{NamespacedName: client.ObjectKeyFromObject(h.infra)}
	h.owner = &clusterv1.Cluster{ObjectMeta: testMeta(), Spec: clusterv1.ClusterSpec{
		InfrastructureRef: clusterv1.ContractVersionedObjectReference{APIGroup: infrav1.GroupVersion.Group, Kind: clusterKind, Name: h.infra.Name},
	}}
	persist(h.owner)
	Expect(controllerutil.SetOwnerReference(h.owner, h.infra, k8sClient.Scheme())).To(Succeed())
	Expect(k8sClient.Update(ctx, h.infra)).To(Succeed())
	DeferCleanup(func() {
		h.refresh()
		if controllerutil.RemoveFinalizer(h.infra, ClusterFinalizer) {
			Expect(k8sClient.Update(ctx, h.infra)).To(Succeed())
		}
	})
	scope := c.Scope{Namespace: h.infra.Namespace, Platform: c.Cloud, ConnectionID: "cloud-id", Project: h.infra.Spec.Project}
	h.session = &clusterSession{
		expected: network.Key{Scope: scope, ClusterUID: string(h.owner.UID), NetworkID: h.infra.Spec.NetworkID},
		result:   network.Result{ReservationID: "lease-id", Endpoint: clusterv1.APIEndpoint{Host: "192.0.2.44", Port: 6443}},
	}
	h.registration = identity.Registration{Tenant: "team", Scope: scope, Endpoint: srv.URL, Credential: client.ObjectKeyFromObject(secret),
		CA: client.ObjectKeyFromObject(trust), VersionVerified: true}
	authorize := func(context.Context, identity.Request) (identity.Registration, error) { return h.registration, nil }
	pool, err := identity.NewPool(k8sClient, authorize, func(context.Context, identity.Registration, *http.Client, identity.Credentials) (identity.Session, error) {
		h.session.logins++
		return h.session, nil
	}, 5*time.Second)
	Expect(err).NotTo(HaveOccurred())
	h.reconciler = &ZStackClusterReconciler{Client: k8sClient, APIReader: k8sClient, Scheme: k8sClient.Scheme(), Observer: cluster.Observer{
		Authorize: authorize, Sessions: pool,
		External: func(_ context.Context, key network.Key, ep clusterv1.APIEndpoint) (string, c.Decision) {
			Expect(key).To(Equal(h.session.expected))
			Expect(ep).To(Equal(h.owner.Spec.ControlPlaneEndpoint))
			return "external-pinned", c.Allowed
		},
	}}
	return h
}

func (h *clusterCase) refresh() {
	GinkgoHelper()
	h.infra = &infrav1.ZStackCluster{}
	Expect(k8sClient.Get(ctx, h.req.NamespacedName, h.infra)).To(Succeed())
}

func (h *clusterCase) run() ctrl.Result {
	GinkgoHelper()
	result, err := h.reconciler.Reconcile(ctx, h.req)
	Expect(err).NotTo(HaveOccurred())
	h.refresh()
	return result
}

var _ = Describe("ZStackCluster reconciliation", func() {
	DescribeTable("does not open a session when ineligible", func(change func(*clusterCase)) {
		h := newClusterCase(infrav1.EndpointManaged)
		change(h)
		Expect(k8sClient.Update(ctx, h.owner)).To(Succeed())
		Expect(k8sClient.Update(ctx, h.infra)).To(Succeed())
		version := h.infra.ResourceVersion
		h.run()
		Expect(h.infra.ResourceVersion).To(Equal(version))
		Expect(h.session.logins).To(BeZero())
	}, Entry("missing owner", func(h *clusterCase) { h.infra.OwnerReferences = nil }),
		Entry("stale owner", func(h *clusterCase) { h.infra.OwnerReferences[0].UID = "stale" }),
		Entry("wrong reverse reference", func(h *clusterCase) { h.owner.Spec.InfrastructureRef.Name = "other" }),
		Entry("owner paused", func(h *clusterCase) { h.owner.Spec.Paused = new(true) }),
		Entry("infra paused", func(h *clusterCase) { h.infra.Annotations = map[string]string{clusterv1.PausedAnnotation: ""} }),
		Entry("externally managed", func(h *clusterCase) {
			h.infra.Annotations = map[string]string{clusterv1.ManagedByAnnotation: "elsewhere"}
		}))

	It("publishes only the managed endpoint and retains initialization across degradation", func() {
		h := newClusterCase(infrav1.EndpointManaged)
		h.run()
		Expect(h.infra.Spec.ControlPlaneEndpoint).To(Equal(&h.session.result.Endpoint))
		Expect(h.infra.Status.Initialization.Provisioned).To(Equal(new(true)))
		Expect(h.infra.Status.OwnedEndpointID).To(BeEmpty())
		Expect(h.infra.Finalizers).To(ContainElement(ClusterFinalizer))
		Expect(h.infra.Status.VerifiedScope.ConnectionID).To(Equal(h.registration.Scope.ConnectionID))
		ready := meta.FindStatusCondition(h.infra.Status.Conditions, clusterv1.ReadyCondition)
		Expect(ready.Status).To(Equal(metav1.ConditionTrue))
		Expect(ready.ObservedGeneration).To(Equal(h.infra.Generation))
		version := h.infra.ResourceVersion
		h.run()
		Expect(h.infra.ResourceVersion).To(Equal(version))
		h.session.result = network.Result{Failure: c.Timeout, Reason: "timeout", Recheck: true}
		Expect(h.run().RequeueAfter).To(Equal(clusterRetry))
		Expect(h.infra.Status.Initialization.Provisioned).To(Equal(new(true)))
		Expect(meta.IsStatusConditionFalse(h.infra.Status.Conditions, clusterv1.ReadyCondition)).To(BeTrue())
	})

	It("waits for external input and never writes the owner's endpoint", func() {
		h := newClusterCase(infrav1.EndpointExternal)
		h.run()
		Expect(h.session.logins).To(BeZero())
		Expect(h.infra.Status.Initialization.Provisioned).To(BeNil())
		h.owner.Spec.ControlPlaneEndpoint = clusterv1.APIEndpoint{Host: "api.example.test", Port: 6443}
		Expect(k8sClient.Update(ctx, h.owner)).To(Succeed())
		Expect(clusterRequests(ctx, h.owner)).To(Equal([]ctrl.Request{h.req}))
		h.run()
		h.run()
		Expect(h.infra.Spec.ControlPlaneEndpoint).To(BeNil())
		Expect(h.infra.Status.Initialization.Provisioned).To(Equal(new(true)))
		Expect(h.infra.Status.OwnedEndpointID).To(BeEmpty())
		var current clusterv1.Cluster
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(h.owner), &current)).To(Succeed())
		Expect(current.ResourceVersion).To(Equal(h.owner.ResourceVersion))
		Expect(current.Spec.ControlPlaneEndpoint).To(Equal(h.owner.Spec.ControlPlaneEndpoint))
	})

	It("rejects reuse of a connection name after loss of status", func() {
		h := newClusterCase(infrav1.EndpointManaged)
		h.run()
		binding := h.infra.Annotations[infrav1.ClusterBindingAnnotation]
		h.infra.Status = infrav1.ZStackClusterStatus{}
		Expect(k8sClient.Status().Update(ctx, h.infra)).To(Succeed())
		h.registration.Scope.ConnectionID = "replacement"
		h.run()
		Expect(h.infra.Annotations[infrav1.ClusterBindingAnnotation]).To(Equal(binding))
		Expect(h.session.logins).To(Equal(1))
		Expect(h.infra.Status.Initialization.Provisioned).To(BeNil())
		Expect(meta.IsStatusConditionFalse(h.infra.Status.Conditions, clusterv1.ReadyCondition)).To(BeTrue())
	})

	It("discards a paused owner and a concurrent infrastructure edit", func() {
		h := newClusterCase(infrav1.EndpointManaged)
		h.session.duringCheck = func() {
			h.owner.Spec.Paused = new(true)
			Expect(k8sClient.Update(ctx, h.owner)).To(Succeed())
		}
		h.run()
		Expect(h.infra.Spec.ControlPlaneEndpoint).To(BeNil())
		h.owner.Spec.Paused = nil
		Expect(k8sClient.Update(ctx, h.owner)).To(Succeed())
		h.session.duringCheck = func() {
			h.infra.Labels = map[string]string{"updated": "true"}
			Expect(k8sClient.Update(ctx, h.infra)).To(Succeed())
		}
		_, err := h.reconciler.Reconcile(ctx, h.req)
		Expect(apierrors.IsConflict(err)).To(BeTrue())
		h.refresh()
		Expect(h.infra.Spec.ControlPlaneEndpoint).To(BeNil())
		h.session.duringCheck = nil
		h.run()
		Expect(h.infra.Labels).To(HaveKeyWithValue("updated", "true"))
		Expect(h.infra.Status.Initialization.Provisioned).To(Equal(new(true)))
	})
})
