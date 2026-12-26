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
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/cluster-api/controllers/external"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
)

func clusterSpec(policy infrav1.EndpointPolicy) infrav1.ZStackClusterSpec {
	return infrav1.ZStackClusterSpec{
		Platform: infrav1.PlatformCloud, Project: "project-a", ConnectionSecret: "cloud-a",
		NetworkID: "network-a", EndpointPolicy: policy,
	}
}

func machineParameters() infrav1.MachineParameters {
	return infrav1.MachineParameters{
		ImageID: "image-demo-1", NetworkID: "network-a", OfferingID: "worker-demo", RootDiskGiB: 40,
	}
}

func testMeta() metav1.ObjectMeta {
	return metav1.ObjectMeta{GenerateName: "schema-", Namespace: "default"}
}

func machineTemplate(parameters infrav1.MachineParameters) *infrav1.ZStackMachineTemplate {
	return &infrav1.ZStackMachineTemplate{
		ObjectMeta: testMeta(),
		Spec:       infrav1.ZStackMachineTemplateSpec{Template: infrav1.ZStackMachineTemplateResource{Spec: parameters}},
	}
}

func persist(obj client.Object) {
	GinkgoHelper()
	Expect(k8sClient.Create(ctx, obj)).To(Succeed())
	DeferCleanup(func() { Expect(k8sClient.Delete(ctx, obj)).To(Succeed()) })
}

func receipt() *infrav1.OperationReceipt {
	return &infrav1.OperationReceipt{
		Type: "Create", ID: "operation-a", TaskID: "task-a", Phase: "Succeeded",
		LastTransitionTime: metav1.NewTime(time.Now().Truncate(time.Second)),
	}
}

var _ = Describe("Infrastructure API persistence", func() {
	DescribeTable("reports initialization for each endpoint owner", func(policy infrav1.EndpointPolicy) {
		cluster := &infrav1.ZStackCluster{ObjectMeta: testMeta(), Spec: clusterSpec(policy)}
		persist(cluster)
		want := clusterSpec(policy)
		status := infrav1.ZStackClusterStatus{
			Initialization: infrav1.InitializationStatus{Provisioned: new(true)},
			FailureDomains: []clusterv1.FailureDomain{{Name: "zone-a", ControlPlane: new(true)}},
			VerifiedScope:  &infrav1.VerifiedScope{Platform: want.Platform, ConnectionID: "connection-a", Project: want.Project},
			Operation:      receipt(),
		}
		if policy == infrav1.EndpointManaged {
			want.ControlPlaneEndpoint = &clusterv1.APIEndpoint{Host: "10.20.0.10", Port: 6443}
			cluster.Spec = want
			Expect(k8sClient.Update(ctx, cluster)).To(Succeed())
			status.OwnedEndpointID = "endpoint-a"
		}
		cluster.Status = status
		Expect(k8sClient.Status().Update(ctx, cluster)).To(Succeed())
		var got infrav1.ZStackCluster
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cluster), &got)).To(Succeed())
		Expect(got.Spec).To(Equal(want))
		Expect(got.Status).To(Equal(status))
	}, Entry("external", infrav1.EndpointExternal), Entry("managed", infrav1.EndpointManaged))

	It("rejects conflicting ownership and partial provider output", func() {
		spec := clusterSpec(infrav1.EndpointExternal)
		spec.ControlPlaneEndpoint = &clusterv1.APIEndpoint{Host: "10.20.0.10", Port: 6443}
		reject := func() {
			GinkgoHelper()
			err := k8sClient.Create(ctx, &infrav1.ZStackCluster{ObjectMeta: testMeta(), Spec: spec})
			Expect(apierrors.IsInvalid(err)).To(BeTrue(), "expected invalid endpoint, got %v", err)
		}
		reject()
		spec.EndpointPolicy = infrav1.EndpointManaged
		spec.ControlPlaneEndpoint.Port = 0
		reject()
	})

	DescribeTable("validates sizing on both kinds", func(offering string, cpu int32, memory int64, valid bool) {
		params := machineParameters()
		params.OfferingID, params.CPU, params.MemoryBytes = offering, cpu, memory
		machine := &infrav1.ZStackMachine{ObjectMeta: testMeta(), Spec: infrav1.ZStackMachineSpec{MachineParameters: params}}
		for _, obj := range []client.Object{machine, machineTemplate(params)} {
			if valid {
				persist(obj)
				continue
			}
			err := k8sClient.Create(ctx, obj)
			Expect(apierrors.IsInvalid(err)).To(BeTrue(), "expected invalid %T, got %v", obj, err)
		}
	}, Entry("explicit resources", "", int32(2), int64(4<<30), true),
		Entry("mixed", "small", int32(2), int64(4<<30), false),
		Entry("no size", "", int32(0), int64(0), false),
		Entry("CPU only", "", int32(2), int64(0), false),
		Entry("memory only", "", int32(0), int64(4<<30), false),
		Entry("negative CPU", "", int32(-1), int64(4<<30), false),
		Entry("negative memory", "", int32(2), int64(-1), false),
		Entry("blank offering", " ", int32(0), int64(0), false))

	It("prunes instance state before CAPI can copy it into either clone", func() {
		template := machineTemplate(machineParameters())
		persist(template)
		raw := &unstructured.Unstructured{}
		raw.SetGroupVersionKind(infrav1.GroupVersion.WithKind("ZStackMachineTemplate"))
		key := client.ObjectKeyFromObject(template)
		Expect(k8sClient.Get(ctx, key, raw)).To(Succeed())
		original := raw.DeepCopy()
		for _, field := range []string{"vmUUID", "providerID", "taskID", "operationID", "bootstrap", "userData", "credentials"} {
			Expect(unstructured.SetNestedField(raw.Object, "synthetic", "spec", "template", "spec", field)).To(Succeed())
		}
		annotations := map[string]string{infrav1.InstanceBindingAnnotation: "synthetic"}
		Expect(unstructured.SetNestedStringMap(raw.Object, annotations, "spec", "template", "metadata", "annotations")).To(Succeed())
		Expect(unstructured.SetNestedField(raw.Object, "synthetic", "spec", "template", "status", "vmUUID")).To(Succeed())
		Expect(k8sClient.Update(ctx, raw, client.FieldValidation(metav1.FieldValidationIgnore))).To(Succeed())
		Expect(k8sClient.Get(ctx, key, raw)).To(Succeed())
		Expect(raw.Object["spec"]).To(Equal(original.Object["spec"]))

		first := cloneMachine(raw)
		first.Spec.ProviderID = "zstack://cloud/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		Expect(k8sClient.Update(ctx, first)).To(Succeed())
		want := infrav1.ZStackMachineStatus{
			VMUUID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", FailureDomain: "zone-a",
			Addresses:      clusterv1.MachineAddresses{{Type: clusterv1.MachineInternalIP, Address: "10.20.0.21"}},
			Initialization: infrav1.InitializationStatus{Provisioned: new(true)}, Operation: receipt(),
		}
		first.Status = want
		Expect(k8sClient.Status().Update(ctx, first)).To(Succeed())
		second := cloneMachine(raw)
		var got infrav1.ZStackMachine
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(first), &got)).To(Succeed())
		Expect(got.UID).NotTo(Equal(second.UID))
		Expect(got.Spec.ProviderID).To(Equal(first.Spec.ProviderID))
		Expect(got.Status).To(Equal(want))
		Expect(got.Spec.MachineParameters).To(Equal(second.Spec.MachineParameters))

		Expect(k8sClient.Get(ctx, key, template)).To(Succeed())
		template.Spec.Template.Spec.RootDiskGiB++
		Expect(apierrors.IsInvalid(k8sClient.Update(ctx, template))).To(BeTrue())
	})
})

func cloneMachine(raw *unstructured.Unstructured) *infrav1.ZStackMachine {
	GinkgoHelper()
	clone, err := external.GenerateTemplate(&external.GenerateTemplateInput{
		Template: raw, TemplateName: raw.GetName(), TemplateGroupKind: raw.GroupVersionKind().GroupKind(),
		Namespace: raw.GetNamespace(), ClusterName: "demo",
	})
	Expect(err).NotTo(HaveOccurred())
	persist(clone)
	var machine infrav1.ZStackMachine
	Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(clone), &machine)).To(Succeed())
	Expect(machine.Spec).To(Equal(infrav1.ZStackMachineSpec{MachineParameters: machineParameters()}))
	Expect(machine.Status).To(BeZero())
	Expect(machine.Annotations).NotTo(HaveKey(infrav1.InstanceBindingAnnotation))
	return &machine
}
