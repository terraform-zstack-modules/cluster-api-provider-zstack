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
package identity

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	. "github.com/onsi/gomega"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

const clusterKind = "Cluster"

type bindingFixture struct {
	api     client.Client
	store   BindingStore
	target  BindingTarget
	source  *testSource
	vm      *infrav1.ZStackMachine
	machine *clusterv1.Machine
	cluster *clusterv1.Cluster
	infra   *infrav1.ZStackCluster
}

func bindingSetup(t *testing.T, platform contracts.Platform) *bindingFixture {
	t.Helper()
	g := NewWithT(t)
	s := runtime.NewScheme()
	g.Expect(infrav1.AddToScheme(s)).To(Succeed())
	g.Expect(clusterv1.AddToScheme(s)).To(Succeed())
	src := source(t, platform)
	meta := func(name string) metav1.ObjectMeta {
		return metav1.ObjectMeta{Name: name, Namespace: src.req.Namespace, UID: types.UID("uid-" + name)}
	}
	ref := func(kind, name string) clusterv1.ContractVersionedObjectReference {
		return clusterv1.ContractVersionedObjectReference{
			APIGroup: infrav1.GroupVersion.Group, Kind: kind, Name: name,
		}
	}
	cluster := &clusterv1.Cluster{ObjectMeta: meta("demo")}
	infra := &infrav1.ZStackCluster{ObjectMeta: meta("demo-infra")}
	machine := &clusterv1.Machine{ObjectMeta: meta("worker")}
	vm := &infrav1.ZStackMachine{ObjectMeta: meta("worker-infra")}
	cluster.Spec.InfrastructureRef = ref("ZStackCluster", infra.Name)
	machine.Spec.ClusterName = cluster.Name
	machine.Spec.InfrastructureRef = ref("ZStackMachine", vm.Name)
	infra.OwnerReferences = []metav1.OwnerReference{{APIVersion: clusterv1.GroupVersion.String(), Kind: clusterKind, Name: cluster.Name, UID: cluster.UID}}
	infra.Spec = infrav1.ZStackClusterSpec{
		Platform: infrav1.Platform(platform), Project: src.req.Project, ConnectionSecret: src.reg.Credential.Name,
		NetworkID: src.req.NetworkID, EndpointPolicy: infrav1.EndpointManaged,
	}
	vm.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(machine, clusterv1.GroupVersion.WithKind("Machine"))}
	vm.Spec.MachineParameters = infrav1.MachineParameters{NetworkID: src.req.NetworkID, ImageID: "image-demo-1", OfferingID: "worker-demo", RootDiskGiB: 40}
	vm.Status.Addresses = clusterv1.MachineAddresses{{Type: clusterv1.MachineInternalIP, Address: "10.20.0.21"}}
	vm.Annotations = map[string]string{clusterv1.TemplateClonedFromNameAnnotation: "worker-template"}
	api := fake.NewClientBuilder().WithScheme(s).WithStatusSubresource(vm).WithObjects(cluster, infra, machine, vm).Build()
	return &bindingFixture{
		api: api, store: BindingStore{Reader: api, Writer: api, Authorize: src.authorize},
		target: BindingTarget{Key: client.ObjectKeyFromObject(vm), InfrastructureUID: vm.UID, MachineUID: machine.UID, ClusterUID: cluster.UID, Scope: src.reg.Scope},
		source: src, vm: vm, machine: machine, cluster: cluster, infra: infra,
	}
}

func (f *bindingFixture) get(t *testing.T) *infrav1.ZStackMachine {
	t.Helper()
	obj := &infrav1.ZStackMachine{}
	NewWithT(t).Expect(f.api.Get(t.Context(), f.target.Key, obj)).To(Succeed())
	return obj
}

func (f *bindingFixture) ensure(t *testing.T) contracts.Operation {
	t.Helper()
	op, err := f.store.Ensure(t.Context(), f.target)
	NewWithT(t).Expect(err).NotTo(HaveOccurred())
	return op
}

func TestBindingRecovery(t *testing.T) {
	for _, platform := range []contracts.Platform{contracts.Cloud, contracts.ZSvirt} {
		t.Run(string(platform), func(t *testing.T) {
			g, ctx := NewWithT(t), t.Context()
			f := bindingSetup(t, platform)
			_, err := f.store.Read(ctx, f.target)
			g.Expect(err).To(MatchError(ErrBindingMissing))
			first := f.ensure(t)
			g.Expect(first.Check(f.target.Scope, contracts.Create)).To(Equal(contracts.NoFailure))
			g.Expect(first.Binding.VMUUID).To(MatchRegexp("^[0-9a-f]{32}$"))
			g.Expect(first.ID).NotTo(Equal(first.Binding.VMUUID))
			saved := f.get(t)
			g.Expect(saved.Annotations).To(HaveKeyWithValue(clusterv1.TemplateClonedFromNameAnnotation, "worker-template"))
			raw := saved.Annotations[infrav1.InstanceBindingAnnotation]
			g.Expect(raw).NotTo(ContainSubstring(f.source.reg.Credential.Name))
			g.Expect(raw).NotTo(ContainSubstring(saved.Status.Addresses[0].Address))
			g.Expect(raw).NotTo(ContainSubstring(marker))
			g.Expect(f.ensure(t)).To(Equal(first))
			g.Expect(f.get(t).ResourceVersion).To(Equal(saved.ResourceVersion))
			saved.Status = infrav1.ZStackMachineStatus{}
			g.Expect(f.api.Status().Update(ctx, saved)).To(Succeed())
			restarted := BindingStore{Reader: f.api, Authorize: f.source.authorize}
			g.Expect(restarted.Read(ctx, f.target)).To(Equal(first))
			calls := 0
			g.Expect(restarted.WithCreateBinding(ctx, f.target, first, func(_ context.Context, op contracts.Operation) error {
				g.Expect(op).To(Equal(first))
				calls++
				return nil
			})).To(Succeed())
			g.Expect(calls).To(Equal(1))
		})
	}
}

func TestBindingReplacement(t *testing.T) {
	g, ctx := NewWithT(t), t.Context()
	f := bindingSetup(t, contracts.Cloud)
	op := f.ensure(t)
	old := f.get(t)
	g.Expect(f.api.Delete(ctx, old)).To(Succeed())
	replacement := old.DeepCopy()
	replacement.UID = "replacement"
	replacement.ResourceVersion = ""
	g.Expect(f.api.Create(ctx, replacement)).To(Succeed())
	_, err := f.store.Ensure(ctx, f.target)
	g.Expect(err).To(MatchError(ErrOwnerMismatch))
	f.target.InfrastructureUID = replacement.UID
	_, err = f.store.Ensure(ctx, f.target)
	g.Expect(err).To(MatchError(ErrBindingImmutable))
	// A new Machine with the same name and IP gets a fresh identity, never the
	// copied record. The fake API bypasses admission to exercise restore safety.
	g.Expect(f.api.Delete(ctx, replacement)).To(Succeed())
	g.Expect(f.api.Delete(ctx, f.machine)).To(Succeed())
	f.machine.UID = "new-owner"
	f.machine.ResourceVersion = ""
	g.Expect(f.api.Create(ctx, f.machine)).To(Succeed())
	replacement.OwnerReferences[0].UID = f.machine.UID
	replacement.ResourceVersion = ""
	replacement.UID = "new-infra"
	delete(replacement.Annotations, infrav1.InstanceBindingAnnotation)
	g.Expect(f.api.Create(ctx, replacement)).To(Succeed())
	f.target.MachineUID = f.machine.UID
	f.target.InfrastructureUID = replacement.UID
	next := f.ensure(t)
	g.Expect(next.Binding.VMUUID).NotTo(Equal(op.Binding.VMUUID))
	g.Expect(next.ID).NotTo(Equal(op.ID))
	g.Expect(f.get(t).Status.Addresses).To(Equal(old.Status.Addresses))
}

func TestBindingRejectsChanges(t *testing.T) {
	for name, change := range map[string]func(*bindingFixture, *infrav1.ZStackMachine, *contracts.Operation){
		"namespace": func(f *bindingFixture, _ *infrav1.ZStackMachine, _ *contracts.Operation) {
			f.target.Key.Namespace = "elsewhere"
		},
		"connection": func(f *bindingFixture, _ *infrav1.ZStackMachine, _ *contracts.Operation) {
			f.source.reg.Scope.ConnectionID = "replacement"
			f.target.Scope = f.source.reg.Scope
		},
		"project": func(f *bindingFixture, _ *infrav1.ZStackMachine, _ *contracts.Operation) {
			f.target.Scope.Project = "different-project"
		},
		"platform": func(f *bindingFixture, _ *infrav1.ZStackMachine, _ *contracts.Operation) {
			f.target.Scope.Platform = contracts.ZSvirt
		},
		"stale cluster": func(f *bindingFixture, _ *infrav1.ZStackMachine, _ *contracts.Operation) {
			f.target.ClusterUID = "new-cluster"
		},
		"stale machine": func(f *bindingFixture, _ *infrav1.ZStackMachine, _ *contracts.Operation) {
			f.target.MachineUID = "new-machine"
		},
		"wrong owner": func(_ *bindingFixture, vm *infrav1.ZStackMachine, _ *contracts.Operation) {
			vm.OwnerReferences[0].UID = "wrong"
		},
		"network": func(_ *bindingFixture, vm *infrav1.ZStackMachine, _ *contracts.Operation) {
			vm.Spec.NetworkID = "different-network"
		},
		"providerID": func(_ *bindingFixture, vm *infrav1.ZStackMachine, _ *contracts.Operation) {
			vm.Spec.ProviderID = "zstack://cloud/other"
		},
		"paused": func(_ *bindingFixture, vm *infrav1.ZStackMachine, _ *contracts.Operation) {
			vm.Annotations[clusterv1.PausedAnnotation] = ""
		},
		"corrupt": func(_ *bindingFixture, vm *infrav1.ZStackMachine, _ *contracts.Operation) {
			vm.Annotations[infrav1.InstanceBindingAnnotation] = marker
		},
		"duplicate": func(_ *bindingFixture, vm *infrav1.ZStackMachine, _ *contracts.Operation) {
			raw := vm.Annotations[infrav1.InstanceBindingAnnotation]
			vm.Annotations[infrav1.InstanceBindingAnnotation] = strings.Replace(raw, "{", `{"version":1,`, 1)
		},
		"wrong intent": func(_ *bindingFixture, _ *infrav1.ZStackMachine, op *contracts.Operation) { op.ID = newID() },
		"retire": func(_ *bindingFixture, _ *infrav1.ZStackMachine, op *contracts.Operation) {
			op.Action = contracts.Retire
		},
	} {
		t.Run(name, func(t *testing.T) {
			g, ctx := NewWithT(t), t.Context()
			f := bindingSetup(t, contracts.Cloud)
			op := f.ensure(t)
			vm := f.get(t)
			change(f, vm, &op)
			g.Expect(f.api.Update(ctx, vm)).To(Succeed())
			calls := 0
			err := f.store.WithCreateBinding(ctx, f.target, op, func(context.Context, contracts.Operation) error { calls++; return nil })
			g.Expect(err).To(HaveOccurred())
			g.Expect(err.Error()).NotTo(ContainSubstring(marker))
			g.Expect(calls).To(BeZero())
		})
	}
}

type patchHook struct {
	client.Writer
	apply func(context.Context, client.Object, client.Patch, ...client.PatchOption) error
}

func (h patchHook) Patch(ctx context.Context, obj client.Object, p client.Patch, opts ...client.PatchOption) error {
	return h.apply(ctx, obj, p, opts...)
}

// Both contenders read the same resourceVersion before either patch starts.
func TestBindingRace(t *testing.T) {
	g, ctx := NewWithT(t), t.Context()
	f := bindingSetup(t, contracts.Cloud)
	var ready sync.WaitGroup
	ready.Add(2)
	f.store.Writer = patchHook{apply: func(ctx context.Context, obj client.Object, p client.Patch, opts ...client.PatchOption) error {
		ready.Done()
		ready.Wait()
		return f.api.Patch(ctx, obj, p, opts...)
	}}
	type result struct {
		op  contracts.Operation
		err error
	}
	results := make(chan result, 2)
	var writes atomic.Int32
	for range 2 {
		go func() {
			op, err := f.store.Ensure(ctx, f.target)
			if err == nil {
				err = f.store.WithCreateBinding(ctx, f.target, op, func(context.Context, contracts.Operation) error { writes.Add(1); return nil })
			}
			results <- result{op, err}
		}()
	}
	a, b := <-results, <-results
	if a.err != nil {
		a, b = b, a
	}
	g.Expect(a.err).NotTo(HaveOccurred())
	g.Expect(b.err).To(MatchError(ErrBindingConflict))
	g.Expect(b.op).To(BeZero())
	g.Expect(writes.Load()).To(Equal(int32(1)))
	g.Expect(f.ensure(t)).To(Equal(a.op))
}

func TestBindingFailedPersistence(t *testing.T) {
	const lostResponse = "lost response"
	for _, mode := range []string{"rejected", lostResponse, "discarded"} {
		t.Run(mode, func(t *testing.T) {
			g, ctx := NewWithT(t), t.Context()
			f := bindingSetup(t, contracts.Cloud)
			f.store.Writer = patchHook{apply: func(ctx context.Context, obj client.Object, p client.Patch, opts ...client.PatchOption) error {
				switch mode {
				case lostResponse:
					g.Expect(f.api.Patch(ctx, obj, p, opts...)).To(Succeed())
				case "discarded":
					return nil
				}
				return errors.New(marker)
			}}
			writes := 0
			op, err := f.store.Ensure(ctx, f.target)
			if err == nil {
				writes++
			}
			g.Expect(writes).To(BeZero())
			g.Expect(op).To(BeZero())
			g.Expect(err.Error()).NotTo(ContainSubstring(marker))
			saved, err := f.store.Read(ctx, f.target)
			if mode == lostResponse {
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(f.ensure(t)).To(Equal(saved))
			} else {
				g.Expect(err).To(MatchError(ErrBindingMissing))
			}
		})
	}
}

func TestBindingReadDuringDeletion(t *testing.T) {
	g, ctx := NewWithT(t), t.Context()
	f := bindingSetup(t, contracts.Cloud)
	op := f.ensure(t)
	vm := f.get(t)
	vm.Finalizers = []string{"test.example.com/retain"}
	g.Expect(f.api.Update(ctx, vm)).To(Succeed())
	g.Expect(f.api.Delete(ctx, vm)).To(Succeed())
	g.Expect(f.store.Read(ctx, f.target)).To(Equal(op))
	_, err := f.store.Ensure(ctx, f.target)
	g.Expect(err).To(MatchError(ErrBindingUnavailable))
	g.Expect(f.store.WithCreateBinding(ctx, f.target, op, func(context.Context, contracts.Operation) error {
		t.Fatal("dispatched create after deletion began")
		return nil
	})).To(MatchError(ErrBindingUnavailable))
}

func TestBindingRecheckDuringAuthorization(t *testing.T) {
	for _, kind := range []string{"ZStackMachine", "Machine", clusterKind, "ZStackCluster"} {
		t.Run(kind, func(t *testing.T) {
			g, ctx := NewWithT(t), t.Context()
			f := bindingSetup(t, contracts.Cloud)
			op := f.ensure(t)
			f.store.Authorize = func(ctx context.Context, req Request) (Registration, error) {
				switch kind {
				case "ZStackMachine":
					vm := f.get(t)
					vm.Annotations[clusterv1.PausedAnnotation] = ""
					g.Expect(f.api.Update(ctx, vm)).To(Succeed())
				case "Machine":
					f.machine.Spec.InfrastructureRef.Name = "another-infra"
					g.Expect(f.api.Update(ctx, f.machine)).To(Succeed())
				case clusterKind:
					g.Expect(f.api.Delete(ctx, f.cluster)).To(Succeed())
					f.cluster.UID = "recreated-cluster"
					f.cluster.ResourceVersion = ""
					g.Expect(f.api.Create(ctx, f.cluster)).To(Succeed())
				case "ZStackCluster":
					g.Expect(f.api.Delete(ctx, f.infra)).To(Succeed())
					f.infra.UID = "recreated-infra"
					f.infra.ResourceVersion = ""
					g.Expect(f.api.Create(ctx, f.infra)).To(Succeed())
				}
				return f.source.authorize(ctx, req)
			}
			err := f.store.WithCreateBinding(ctx, f.target, op, func(context.Context, contracts.Operation) error {
				t.Fatal("dispatched with stale owner")
				return nil
			})
			g.Expect(err).To(HaveOccurred())
		})
	}
}

func TestBindingConflictingObservation(t *testing.T) {
	g, ctx := NewWithT(t), t.Context()
	f := bindingSetup(t, contracts.Cloud)
	op := f.ensure(t)
	vm := f.get(t)
	vm.Status.VMUUID = newID()
	g.Expect(f.api.Status().Update(ctx, vm)).To(Succeed())
	got, err := f.store.Read(ctx, f.target)
	g.Expect(got).To(BeZero())
	g.Expect(err).To(MatchError(ErrOwnerMismatch))
	_, err = f.store.Ensure(ctx, f.target)
	g.Expect(err).To(MatchError(ErrOwnerMismatch))
	err = f.store.WithCreateBinding(ctx, f.target, op, func(context.Context, contracts.Operation) error {
		t.Fatal("conflicting observation must block creation")
		return nil
	})
	g.Expect(err).To(MatchError(ErrOwnerMismatch))
	vm.Status.VMUUID = op.Binding.VMUUID
	g.Expect(f.api.Status().Update(ctx, vm)).To(Succeed())
	g.Expect(f.store.Read(ctx, f.target)).To(Equal(op))
}

func TestReadWorkerAtPreTerminate(t *testing.T) {
	g, ctx := NewWithT(t), t.Context()
	f := bindingSetup(t, contracts.Cloud)
	op := f.ensure(t)
	m := f.machine
	m.Finalizers = []string{clusterv1.MachineFinalizer}
	m.Annotations = map[string]string{RetirementHook: string(m.UID)}
	g.Expect(f.api.Update(ctx, m)).To(Succeed())
	g.Expect(f.store.CheckRetiringWorker(ctx, f.target, op)).To(HaveOccurred())
	g.Expect(f.api.Delete(ctx, m)).To(Succeed())
	g.Expect(f.store.CheckRetiringWorker(ctx, f.target, op)).To(Succeed())
	g.Expect(f.store.WithCreateBinding(ctx, f.target, op, func(context.Context, contracts.Operation) error { t.Fatal("create dispatched"); return nil })).To(HaveOccurred())
	g.Expect(f.api.Get(ctx, client.ObjectKeyFromObject(m), m)).To(Succeed())
	delete(m.Annotations, RetirementHook)
	g.Expect(f.api.Update(ctx, m)).To(Succeed())
	g.Expect(f.store.CheckRetiringWorker(ctx, f.target, op)).To(HaveOccurred())
}
