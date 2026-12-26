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
	"errors"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
)

// Use the isolated envtest API for both fixture sets. The callback can
// only return a snapshot. Machine and Node writes below simulate upstream
// CAPI/kubelet events and never run inside the provider.
func nodesFromAPI(ctx context.Context, _ *clusterv1.Cluster, _ *infrav1.ZStackCluster) ([]corev1.Node, error) {
	var list corev1.NodeList
	err := k8sClient.List(ctx, &list)
	return list.Items, err
}

func expectIdentity(h *machineCase, status metav1.ConditionStatus, reason string) {
	GinkgoHelper()
	cond := meta.FindStatusCondition(h.obj.Status.Conditions, NodeIdentityVerified)
	Expect(cond).NotTo(BeNil())
	Expect(cond.Status).To(Equal(status))
	Expect(cond.Reason).To(Equal(reason))
	Expect(cond.ObservedGeneration).To(Equal(h.obj.Generation))
	Expect(h.obj.Status.Initialization.Provisioned).To(HaveValue(BeTrue()))
}

func fixtureNode(h *machineCase, name string) *corev1.Node {
	GinkgoHelper()
	n := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: corev1.NodeSpec{ProviderID: h.obj.Spec.ProviderID}}
	n.Annotations = map[string]string{clusterv1.ClusterNameAnnotation: h.machine.Spec.ClusterName, clusterv1.ClusterNamespaceAnnotation: h.machine.Namespace, clusterv1.MachineAnnotation: h.machine.Name}
	Expect(k8sClient.Create(ctx, n)).To(Succeed())
	n.Status.Addresses = []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: h.cloud.fixedIP}}
	Expect(k8sClient.Status().Update(ctx, n)).To(Succeed())
	return n
}

func identityCase() *machineCase {
	GinkgoHelper()
	h := newMachineCase()
	h.attach()
	h.run()
	persist(h.secret)
	h.r.Nodes = nodesFromAPI
	h.step()
	h.cloud.instances = []c.Instance{{Binding: h.cloud.operation.Binding, Protected: true, State: c.Present, Addresses: []string{h.cloud.fixedIP}}}
	h.step()
	expectIdentity(h, metav1.ConditionFalse, "NodeNotFound")
	h.machine.Spec.ProviderID = h.obj.Spec.ProviderID
	Expect(k8sClient.Update(ctx, h.machine)).To(Succeed())
	return h
}

var _ = Describe("Instance and workload Node identity", func() {
	It("observes CAPI association without changing either Node or Machine, pins the UID and rejects duplicate and recreated Nodes", func() {
		h := identityCase()
		name := "node-" + h.obj.Status.VMUUID
		n := fixtureNode(h, name)
		h.step()
		expectIdentity(h, metav1.ConditionFalse, "NodeRefMissing")
		Expect(h.obj.Annotations).NotTo(HaveKey(infrav1.NodeUIDAnnotation))
		h.machine.Status.NodeRef.Name = name
		Expect(k8sClient.Status().Update(ctx, h.machine)).To(Succeed())
		h.step()
		expectIdentity(h, metav1.ConditionTrue, identity.VerifiedNode)
		Expect(h.obj.Annotations).To(HaveKeyWithValue(infrav1.NodeUIDAnnotation, string(n.UID)))
		other := h.machine.DeepCopy()
		other.ObjectMeta = testMeta()
		other.Status = clusterv1.MachineStatus{}
		Expect(k8sClient.Create(ctx, other)).To(Succeed())
		h.step()
		expectIdentity(h, metav1.ConditionFalse, "MachineIdentityConflict")
		Expect(k8sClient.Delete(ctx, other)).To(Succeed())
		h.step()
		expectIdentity(h, metav1.ConditionTrue, identity.VerifiedNode)
		version := h.obj.ResourceVersion
		h.step()
		Expect(h.obj.ResourceVersion).To(Equal(version))
		duplicate := fixtureNode(h, "duplicate-"+h.obj.Status.VMUUID)
		h.step()
		expectIdentity(h, metav1.ConditionFalse, "DuplicateProviderID")
		for _, obj := range []client.Object{n, duplicate, h.machine} {
			current := obj.DeepCopyObject().(client.Object)
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), current)).To(Succeed())
			Expect(current.GetResourceVersion()).To(Equal(obj.GetResourceVersion()))
		}
		Expect(k8sClient.Delete(ctx, duplicate)).To(Succeed())
		h.step()
		expectIdentity(h, metav1.ConditionTrue, identity.VerifiedNode)
		Expect(k8sClient.Delete(ctx, n)).To(Succeed())
		replacement := fixtureNode(h, name)
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, replacement)).To(Succeed()) })
		Expect(replacement.UID).NotTo(Equal(n.UID))
		h.obj.Status = infrav1.ZStackMachineStatus{}
		Expect(k8sClient.Status().Update(ctx, h.obj)).To(Succeed())
		h.step()
		expectIdentity(h, metav1.ConditionFalse, "NodeUIDChanged")
		Expect(h.obj.Annotations).To(HaveKeyWithValue(infrav1.NodeUIDAnnotation, string(n.UID)))
	})
	It("ignores partial lists and rechecks NodeRef after the remote read", func() {
		h := identityCase()
		n := fixtureNode(h, "node-"+h.obj.Status.VMUUID)
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, n)).To(Succeed()) })
		h.machine.Status.NodeRef.Name = n.Name
		Expect(k8sClient.Status().Update(ctx, h.machine)).To(Succeed())
		h.r.Nodes = func(context.Context, *clusterv1.Cluster, *infrav1.ZStackCluster) ([]corev1.Node, error) {
			return []corev1.Node{*n}, errors.New("synthetic-sensitive-marker")
		}
		Expect(h.step()).To(BeNumerically(">", time.Duration(0)))
		expectIdentity(h, metav1.ConditionUnknown, "WorkloadReadFailed")
		Expect(h.obj.Status.Conditions).NotTo(ContainElement(HaveField("Message", ContainSubstring("synthetic-sensitive-marker"))))
		h.r.Nodes = func(ctx context.Context, owner *clusterv1.Cluster, infra *infrav1.ZStackCluster) ([]corev1.Node, error) {
			h.machine.Status.NodeRef.Name = "foreign"
			Expect(k8sClient.Status().Update(ctx, h.machine)).To(Succeed())
			return nodesFromAPI(ctx, owner, infra)
		}
		h.step()
		expectIdentity(h, metav1.ConditionFalse, "MachineLinkChanged")
		Expect(h.obj.Annotations).NotTo(HaveKey(infrav1.NodeUIDAnnotation))
		h.r.Nodes = nodesFromAPI
		h.step()
		expectIdentity(h, metav1.ConditionFalse, "NodeRefMismatch")
		h.machine.Status.NodeRef.Name = n.Name
		Expect(k8sClient.Status().Update(ctx, h.machine)).To(Succeed())
		h.step()
		expectIdentity(h, metav1.ConditionTrue, identity.VerifiedNode)
		h.cloud.instances = nil
		h.step()
		expectIdentity(h, metav1.ConditionUnknown, "InstanceUnverified")
	})
})
