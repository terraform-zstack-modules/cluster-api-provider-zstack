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
	"net/http"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

var _ = Describe("ZStackMachine Controller", func() {
	Context("When reconciling a resource", func() {
		const (
			resourceName      = "test-resource"
			resourceNamespace = "default"
		)

		ctx := context.Background()

		typeNamespacedName := types.NamespacedName{
			Name:      resourceName,
			Namespace: resourceNamespace,
		}
		zstackmachine := &infrav1.ZStackMachine{}

		BeforeEach(func() {
			By("creating the custom resource for the Kind ZStackMachine")
			err := k8sClient.Get(ctx, typeNamespacedName, zstackmachine)
			if err != nil && errors.IsNotFound(err) {
				resource := &infrav1.ZStackMachine{
					ObjectMeta: metav1.ObjectMeta{
						Name:      resourceName,
						Namespace: resourceNamespace,
					},
					Spec: infrav1.ZStackMachineSpec{MachineParameters: machineParameters()},
				}
				Expect(k8sClient.Create(ctx, resource)).To(Succeed())
			}
		})

		AfterEach(func() {

			resource := &infrav1.ZStackMachine{}
			err := k8sClient.Get(ctx, typeNamespacedName, resource)
			Expect(err).NotTo(HaveOccurred())

			By("Cleanup the specific resource instance ZStackMachine")
			Expect(k8sClient.Delete(ctx, resource)).To(Succeed())
		})
		It("should successfully reconcile the resource", func() {
			By("Reconciling the created resource")
			controllerReconciler := &ZStackMachineReconciler{
				Client: k8sClient,
				Scheme: k8sClient.Scheme(),
			}

			_, err := controllerReconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: typeNamespacedName,
			})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, typeNamespacedName, zstackmachine)).To(Succeed())
			Expect(zstackmachine.Finalizers).To(BeEmpty())
			Expect(zstackmachine.Status.Operation).To(BeNil())
		})
	})
})

const (
	loginEvent  = "login"
	lookupEvent = "lookup"
	submitEvent = "submit"
)

type machineSession struct {
	*clusterSession
	fixedIP   string
	calls     []string
	instances []c.Instance
	operation c.Operation
	before    func(vm.CreateState)
	reply     c.Receipt
}

func (s *machineSession) LookupVM(_ context.Context, b c.Binding) ([]c.Instance, c.Reason) {
	Expect(b).To(Equal(s.operation.Binding))
	s.calls = append(s.calls, lookupEvent)
	return s.instances, c.NoFailure
}
func (s *machineSession) CreateVM(_ context.Context, req c.CreateRequest) c.Receipt {
	s.before(vm.Claimed)
	Expect(req.Operation).To(Equal(s.operation))
	Expect(req.FixedIP).To(Equal(s.fixedIP))
	Expect(req.Bootstrap.Bytes()).NotTo(BeEmpty())
	s.calls = append(s.calls, submitEvent)
	return s.reply
}

type machineCase struct {
	*clusterCase
	obj     *infrav1.ZStackMachine
	machine *clusterv1.Machine
	secret  *corev1.Secret
	cloud   *machineSession
	r       *ZStackMachineReconciler
}

func newMachineCase() *machineCase {
	GinkgoHelper()
	h := &machineCase{clusterCase: newClusterCase(infrav1.EndpointManaged)}
	h.obj = &infrav1.ZStackMachine{ObjectMeta: testMeta(), Spec: infrav1.ZStackMachineSpec{MachineParameters: machineParameters()}}
	persist(h.obj)
	DeferCleanup(func() {
		h.reload()
		if controllerutil.RemoveFinalizer(h.obj, infrav1.MachineFinalizer) {
			Expect(k8sClient.Update(ctx, h.obj)).To(Succeed())
		}
	})
	h.machine = &clusterv1.Machine{ObjectMeta: testMeta()}
	h.machine.Labels = map[string]string{clusterv1.MachineControlPlaneLabel: "", clusterv1.ClusterNameLabel: h.owner.Name}
	h.machine.Spec.ClusterName = h.owner.Name
	h.machine.Spec.InfrastructureRef = clusterv1.ContractVersionedObjectReference{APIGroup: infrav1.GroupVersion.Group, Kind: "ZStackMachine", Name: h.obj.Name}
	h.machine.Spec.Bootstrap = clusterv1.Bootstrap{ConfigRef: clusterv1.ContractVersionedObjectReference{APIGroup: "bootstrap.cluster.x-k8s.io", Kind: "KubeadmConfig", Name: h.obj.Name}, DataSecretName: new(h.obj.Name)}
	persist(h.machine)
	config := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "bootstrap.cluster.x-k8s.io/v1beta2", "kind": "KubeadmConfig", "spec": map[string]any{"format": "cloud-config"}}}
	config.SetNamespace(h.obj.Namespace)
	config.SetName(h.obj.Name)
	labels := map[string]string{clusterv1.ClusterNameLabel: h.owner.Name}
	config.SetLabels(labels)
	Expect(controllerutil.SetControllerReference(h.machine, config, k8sClient.Scheme())).To(Succeed())
	persist(config)
	config.Object["status"] = map[string]any{"dataSecretName": config.GetName(), "initialization": map[string]any{"dataSecretCreated": true}}
	Expect(k8sClient.Status().Update(ctx, config)).To(Succeed())
	h.secret = &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: h.obj.Namespace, Name: h.obj.Name, Labels: labels}, Type: clusterv1.ClusterSecretType, Data: map[string][]byte{"value": []byte("synthetic")}}
	h.secret.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(config, config.GroupVersionKind())}
	h.cloud = &machineSession{clusterSession: h.session, fixedIP: h.session.result.Endpoint.Host, reply: c.NewReceipt(c.Unknown, "", c.Timeout)}
	h.cloud.before = func(want vm.CreateState) {
		h.reload()
		record, err := decodeRecord(h.obj)
		Expect(err).NotTo(HaveOccurred())
		Expect(record.State).To(Equal(want))
		Expect(record.Intent.FixedIP).To(Equal(h.cloud.fixedIP))
		if h.cloud.operation.ID != "" {
			Expect(record.Intent.Operation).To(Equal(h.cloud.operation))
		}
		h.cloud.operation = record.Intent.Operation
	}
	auth := h.reconciler.Observer.Authorize
	pool, err := identity.NewPool(k8sClient, auth, func(context.Context, identity.Registration, *http.Client, identity.Credentials) (identity.Session, error) {
		h.reload()
		record, err := decodeRecord(h.obj)
		Expect(err).NotTo(HaveOccurred())
		h.cloud.before(record.State)
		h.cloud.calls = append(h.cloud.calls, loginEvent)
		return h.cloud, nil
	}, 5*time.Second)
	Expect(err).NotTo(HaveOccurred())
	h.r = &ZStackMachineReconciler{Client: k8sClient, APIReader: k8sClient, Authorize: auth, Sessions: pool,
		CheckMachine: func(ctx context.Context, _ *clusterv1.Cluster, _ *infrav1.ZStackCluster, _ *clusterv1.Machine, _ *infrav1.ZStackMachine) (context.Context, error) {
			return ctx, nil
		},
		Resolve: func(ctx context.Context, key network.Key) (network.Reservation, c.Reason) {
			Expect(key).To(Equal(h.session.expected))
			op, err := FirstCreate(ctx, k8sClient, key, h.session.result.Endpoint.Host)
			Expect(err).NotTo(HaveOccurred())
			return network.Reservation{Key: key, FirstCreate: op, ID: h.session.result.ReservationID, Endpoint: h.session.result.Endpoint}, c.NoFailure
		}}
	return h
}

func (h *machineCase) reload() {
	GinkgoHelper()
	obj := &infrav1.ZStackMachine{}
	Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(h.obj), obj)).To(Succeed())
	h.obj = obj
}

func (h *machineCase) step() time.Duration {
	GinkgoHelper()
	result, err := h.r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(h.obj)})
	Expect(err).NotTo(HaveOccurred())
	h.reload()
	return result.RequeueAfter
}

func (h *machineCase) attach() {
	GinkgoHelper()
	Expect(controllerutil.SetControllerReference(h.machine, h.obj, k8sClient.Scheme())).To(Succeed())
	Expect(k8sClient.Update(ctx, h.obj)).To(Succeed())
}

var _ = Describe("Machine durable provisioning", func() {
	It("handles late owners, cluster readiness and bootstrap before recovering a lost receipt without a Node", func() {
		h := newMachineCase()
		Expect(h.step()).To(BeNumerically(">", 0))
		Expect(h.obj.Finalizers).To(BeEmpty())
		h.attach()
		expected := []reconcile.Request{{NamespacedName: client.ObjectKeyFromObject(h.obj)}}
		Expect(machineRequests(ctx, h.machine)).To(Equal(expected))
		Expect(h.r.relatedMachines(ctx, h.owner)).To(Equal(expected))
		Expect(h.r.relatedMachines(ctx, h.infra)).To(Equal(expected))
		h.owner.Spec.Paused = new(true)
		Expect(k8sClient.Update(ctx, h.owner)).To(Succeed())
		h.step()
		Expect(h.obj.Annotations).NotTo(HaveKey(infrav1.InstanceBindingAnnotation))
		h.owner.Spec.Paused = nil
		Expect(k8sClient.Update(ctx, h.owner)).To(Succeed())
		h.registration.VersionVerified = false
		h.step()
		Expect(h.obj.Finalizers).To(BeEmpty())
		h.registration.VersionVerified = true
		h.step()
		h.cloud.before(vm.Prepared)
		h.run()
		Expect(h.step()).To(BeNumerically(">", 0))
		Expect(h.obj.Status.Conditions).To(HaveLen(1))
		Expect(h.obj.Status.Conditions[0].Reason).To(Equal("WaitingForBootstrap"))
		Expect(h.cloud.calls).To(BeEmpty())
		persist(h.secret)
		h.step()
		Expect(h.cloud.calls).To(Equal([]string{loginEvent, lookupEvent, submitEvent}))
		Expect(h.obj.Status.Initialization.Provisioned).To(BeNil())
		h.cloud.before(vm.Claimed)
		// Lost status and consumed bootstrap cannot restore write authority.
		h.obj.Status = infrav1.ZStackMachineStatus{}
		Expect(k8sClient.Status().Update(ctx, h.obj)).To(Succeed())
		h.secret.Data = nil
		Expect(k8sClient.Update(ctx, h.secret)).To(Succeed())
		h.step()
		Expect(h.cloud.calls).To(HaveLen(4))
		h.cloud.instances = []c.Instance{{Binding: h.cloud.operation.Binding, Protected: true, State: c.Present, Addresses: []string{"192.0.2.99"}}}
		h.step()
		Expect(h.obj.Status.Initialization.Provisioned).To(BeNil())
		h.cloud.instances[0].Addresses = []string{h.session.result.Endpoint.Host}
		h.step()
		Expect(h.obj.Status.Initialization.Provisioned).To(HaveValue(BeTrue()))
		Expect(h.obj.Status.VMUUID).To(Equal(h.cloud.operation.Binding.VMUUID))
		Expect(h.obj.Spec.ProviderID).To(Equal("zstack://cloud/" + h.obj.Status.VMUUID))
		Expect(h.obj.Status.Addresses).To(Equal(clusterv1.MachineAddresses{{Type: clusterv1.MachineInternalIP, Address: h.session.result.Endpoint.Host}}))
		version := h.obj.ResourceVersion
		h.step()
		Expect(h.obj.ResourceVersion).To(Equal(version))
		Expect(h.cloud.calls).To(Equal([]string{loginEvent, lookupEvent, submitEvent, lookupEvent, lookupEvent, lookupEvent, lookupEvent}))
	})
	It("recovers a crash on either side of the claim and rejects stale writers", func() {
		h := newMachineCase()
		h.attach()
		h.run()
		p, err := h.r.parents(ctx, h.obj)
		Expect(err).NotTo(HaveOccurred())
		j, err := h.r.prepare(ctx, h.obj, p)
		Expect(err).NotTo(HaveOccurred())
		current, err := j.Load(ctx, j.target)
		Expect(err).NotTo(HaveOccurred())
		Expect(current.State).To(Equal(vm.Prepared))
		h.reload()
		h.obj.Labels = map[string]string{"test": "concurrent"}
		Expect(k8sClient.Update(ctx, h.obj)).To(Succeed())
		_, err = j.CompareAndSwap(ctx, j.target, current, vm.Claimed, vm.DeliveryVersion{})
		Expect(err).To(MatchError(vm.ErrCreateConflict))
		current, err = j.Load(ctx, j.target)
		Expect(err).NotTo(HaveOccurred())
		_, err = j.CompareAndSwap(ctx, j.target, current, vm.Claimed, vm.DeliveryVersion{})
		Expect(err).NotTo(HaveOccurred())
		_, err = j.CompareAndSwap(ctx, j.target, current, vm.Claimed, vm.DeliveryVersion{})
		Expect(err).To(MatchError(vm.ErrCreateConflict))
		Expect(h.cloud.calls).To(BeEmpty())
		persist(h.secret)
		h.step()
		Expect(h.cloud.calls).To(Equal([]string{loginEvent, lookupEvent}))
		h.cloud.before(vm.Claimed)
	})
	It("keeps workers off the first address and waits for an observed address", func() {
		h := newMachineCase()
		h.attach()
		h.run()
		delete(h.machine.Labels, clusterv1.MachineControlPlaneLabel)
		Expect(k8sClient.Update(ctx, h.machine)).To(Succeed())
		h.cloud.fixedIP = ""
		persist(h.secret)
		h.step()
		Expect(h.cloud.calls).To(BeEmpty())
		h.cloud.before(vm.Prepared)
		resolve := h.r.Resolve
		h.r.Resolve = func(ctx context.Context, key network.Key) (network.Reservation, c.Reason) {
			res, reason := resolve(ctx, key)
			Expect(res.FirstCreate).To(BeZero())
			res.FirstCreate = c.Operation{Action: c.Create, ID: "control", Binding: c.Binding{MachineUID: "other", ClusterUID: key.ClusterUID, Scope: key.Scope, VMUUID: "control-vm"}}
			return res, reason
		}
		h.step()
		Expect(h.cloud.calls).To(Equal([]string{loginEvent, lookupEvent, submitEvent}))
		h.cloud.instances = []c.Instance{{Binding: h.cloud.operation.Binding, Protected: true, State: c.Present}}
		h.step()
		Expect(h.obj.Status.Initialization.Provisioned).To(BeNil())
		Expect(h.obj.Spec.ProviderID).To(BeEmpty())
		h.cloud.instances[0].Addresses = []string{"192.0.2.51"}
		h.step()
		Expect(h.obj.Status.Initialization.Provisioned).To(HaveValue(BeTrue()))
		Expect(h.obj.Status.Addresses[0].Address).To(Equal("192.0.2.51"))
	})
	It("only retries a directly rejected submission", func() {
		h := newMachineCase()
		h.attach()
		h.run()
		persist(h.secret)
		h.cloud.reply = c.NewReceipt(c.Rejected, "", c.PermissionDenied)
		h.step()
		h.cloud.before(vm.Rejected)
		h.cloud.reply = c.NewReceipt(c.Completed, "", c.NoFailure)
		h.step()
		h.cloud.before(vm.Claimed)
		Expect(h.cloud.calls).To(Equal([]string{loginEvent, lookupEvent, submitEvent, lookupEvent, submitEvent}))
	})
})
