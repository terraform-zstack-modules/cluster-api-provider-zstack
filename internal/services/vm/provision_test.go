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

package vm

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/task"
)

const (
	lookupCall = "lookup"
	createCall = "create"
	createJob  = "job-a"
	workerIP   = "10.20.0.21"
	networkID  = "network-a"
)

type testCompute struct {
	mu             sync.Mutex
	caps           c.Capabilities
	reply, poll    c.Receipt
	instances      []c.Instance
	readFailure    c.Reason
	calls          []string
	creates        []c.Operation
	invalidRequest bool
}

func (s *testCompute) Revoke(context.Context) error { return nil }
func (s *testCompute) Capabilities(context.Context, c.Scope, string) (c.Capabilities, c.Reason) {
	return s.caps, c.NoFailure
}
func (s *testCompute) QueryTask(_ context.Context, _ c.Operation, id string) c.Receipt {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, "poll:"+id)
	return s.poll
}
func (s *testCompute) LookupVM(context.Context, c.Binding) ([]c.Instance, c.Reason) {
	s.mu.Lock()
	s.calls = append(s.calls, lookupCall)
	defer s.mu.Unlock()
	return s.instances, s.readFailure
}
func (s *testCompute) CreateVM(_ context.Context, req c.CreateRequest) c.Receipt {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, createCall)
	s.creates = append(s.creates, req.Operation)
	if !bytes.Equal(req.Bootstrap.Bytes(), []byte(content)) || req.FixedIP != workerIP || req.Name != "worker" ||
		req.ImageID != "image-a" || req.NetworkID != networkID || req.OfferingID != "worker-offering" || req.RootDiskGiB != 40 {
		s.invalidRequest = true
	}
	return s.reply
}

// The test controller owns the CAS. Its patch deliberately changes the same
// resourceVersion used by BindingStore's live pre-dispatch guard.
type testJournal struct {
	claimBarrier                 *sync.WaitGroup
	mu                           sync.Mutex
	api                          client.Client
	record                       CreateRecord
	fail, drop, lose, lostReject bool
	afterClaim                   func()
}

func (j *testJournal) Load(context.Context, identity.BindingTarget) (CreateRecord, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.fail {
		return CreateRecord{}, errors.New(sentinel)
	}
	return j.record, nil
}
func (j *testJournal) CompareAndSwap(ctx context.Context, target identity.BindingTarget, before CreateRecord, next CreateState, delivery DeliveryVersion) (string, error) {
	// Both callers must pass the live binding checks before the winner
	// changes resourceVersion. This test targets the journal CAS itself.
	if next == Claimed && j.claimBarrier != nil {
		j.claimBarrier.Done()
		j.claimBarrier.Wait()
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if before != j.record || (next == Rejected && j.lostReject) {
		return "", errors.New(sentinel)
	}
	var vm infrav1.ZStackMachine
	if err := j.api.Get(ctx, target.Key, &vm); err != nil {
		return "", err
	}
	if vm.UID != target.InfrastructureUID || vm.ResourceVersion != before.Revision || vm.DeletionTimestamp != nil {
		return "", errors.New(sentinel)
	}
	if j.drop {
		return "not-durable", nil
	}
	patch := client.MergeFromWithOptions(vm.DeepCopy(), client.MergeFromWithOptimisticLock{})
	vm.Annotations["test.example.com/claim"] = fmt.Sprint(next)
	if err := j.api.Patch(ctx, &vm, patch); err != nil {
		return "", err
	}
	j.record.State, j.record.Revision, j.record.Delivery = next, vm.ResourceVersion, delivery
	if next == Claimed && j.afterClaim != nil {
		j.afterClaim()
	}
	if j.lose {
		return "", errors.New(sentinel)
	}
	return j.record.Revision, nil
}

type provisionFixture struct {
	api     client.Client
	journal *testJournal
	cloud   *testCompute
	target  identity.BindingTarget
	binding identity.BindingStore
	reg     identity.Registration
}

func provisionSetup(t *testing.T) *provisionFixture {
	t.Helper()
	ctx, g := t.Context(), NewWithT(t)
	b := newBootstrapFixture()
	meta := func(name string) metav1.ObjectMeta {
		return metav1.ObjectMeta{Name: name, Namespace: team, UID: types.UID(name + "-uid")}
	}
	ref := func(kind, name string) clusterv1.ContractVersionedObjectReference {
		return clusterv1.ContractVersionedObjectReference{Kind: kind, Name: name, APIGroup: infrav1.GroupVersion.Group}
	}
	vm := &infrav1.ZStackMachine{ObjectMeta: meta("worker-infra")}
	vm.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(&b.machine, clusterv1.GroupVersion.WithKind("Machine"))}
	vm.Spec.MachineParameters = infrav1.MachineParameters{NetworkID: networkID, ImageID: "image-a", OfferingID: "worker-offering", RootDiskGiB: 40}
	b.machine.Spec.InfrastructureRef = ref("ZStackMachine", vm.Name)
	infra := &infrav1.ZStackCluster{ObjectMeta: meta("demo-infra")}
	infra.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(&b.cluster, clusterv1.GroupVersion.WithKind("Cluster"))}
	b.cluster.Spec.InfrastructureRef = ref("ZStackCluster", infra.Name)
	scope := b.op.Binding.Scope
	infra.Spec = infrav1.ZStackClusterSpec{Platform: infrav1.PlatformCloud, NetworkID: networkID, Project: scope.Project, ConnectionSecret: "cloud-a"}
	server := httptest.NewTLSServer(nil)
	t.Cleanup(server.Close)
	ca := &corev1.Secret{ObjectMeta: meta("ca"), Data: map[string][]byte{"ca.crt": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})}}
	login := &corev1.Secret{ObjectMeta: meta(infra.Spec.ConnectionSecret), Data: map[string][]byte{"credentials": []byte(sentinel)}}
	reg := identity.Registration{Tenant: "tenant", Scope: scope, VersionVerified: true, Endpoint: server.URL, CA: client.ObjectKeyFromObject(ca), Credential: client.ObjectKeyFromObject(login)}
	sch := runtime.NewScheme()
	g.Expect(scheme.AddToScheme(sch)).To(Succeed())
	g.Expect(clusterv1.AddToScheme(sch)).To(Succeed())
	g.Expect(infrav1.AddToScheme(sch)).To(Succeed())
	api := fake.NewClientBuilder().WithScheme(sch).WithObjects(vm, infra, &b.cluster, &b.machine, &b.config, &b.secret, ca, login).Build()
	target := identity.BindingTarget{Key: client.ObjectKeyFromObject(vm), InfrastructureUID: vm.UID, MachineUID: b.machine.UID, ClusterUID: b.cluster.UID, Scope: scope}
	store := identity.BindingStore{Reader: api, Writer: api, Authorize: func(context.Context, identity.Request) (identity.Registration, error) { return reg, nil }}
	op, err := store.Ensure(ctx, target)
	g.Expect(err).NotTo(HaveOccurred())
	store.Writer = nil
	g.Expect(api.Get(ctx, target.Key, vm)).To(Succeed())
	record := CreateRecord{Intent: task.Intent{Operation: op, FixedIP: workerIP}, Parameters: vm.Spec.MachineParameters, State: Prepared, Revision: vm.ResourceVersion, ConnectionSecret: reg.Credential.Name}
	caps := b.caps
	caps.NetworkID, caps.Network, caps.TaskQuery = networkID, c.Allowed, c.Allowed
	for _, grant := range []c.Permission{c.ScopeRead, c.CatalogUse, c.VMCreate, c.OperationRead, c.VMRetire} {
		caps.Permissions[grant] = c.Allowed
	}
	cloud := &testCompute{caps: caps, readFailure: c.NotFound, reply: c.NewReceipt(c.Completed, "", c.NoFailure)}
	return &provisionFixture{api: api, target: target, cloud: cloud, journal: &testJournal{api: api, record: record}, binding: store, reg: reg}
}

func (f *provisionFixture) service(t *testing.T) Provisioner {
	t.Helper()
	pool, err := identity.NewPool(f.api, f.binding.Authorize, func(context.Context, identity.Registration, *http.Client, identity.Credentials) (identity.Session, error) {
		return f.cloud, nil
	}, 10*time.Second)
	NewWithT(t).Expect(err).NotTo(HaveOccurred())
	return Provisioner{Bindings: f.binding, Sessions: pool, Bootstrap: BootstrapSource{Reader: f.api}, Journal: f.journal}
}

func (f *provisionFixture) visible() {
	f.cloud.instances = []c.Instance{{Binding: f.journal.record.Intent.Operation.Binding, State: c.Present, Protected: true, Addresses: []string{workerIP}}}
	f.cloud.readFailure = c.NoFailure
}

func TestConcurrentProvision(t *testing.T) {
	f, g := provisionSetup(t), NewWithT(t)
	f.journal.claimBarrier = new(sync.WaitGroup)
	f.journal.claimBarrier.Add(2)
	results := make(chan error, 2)
	for range 2 {
		p := f.service(t)
		go func() {
			_, err := p.Provision(t.Context(), f.target, "")
			results <- err
		}()
	}
	first, second := <-results, <-results
	if first != nil {
		first, second = second, first
	}
	g.Expect(first).NotTo(HaveOccurred())
	g.Expect(second).To(MatchError(ErrCreateConflict))
	g.Expect(f.cloud.creates).To(Equal([]c.Operation{f.journal.record.Intent.Operation}))
	g.Expect(f.cloud.invalidRequest).To(BeFalse())
	g.Expect(f.cloud.calls).To(Equal([]string{lookupCall, lookupCall, createCall}))
	g.Expect(f.journal.record.State).To(Equal(Claimed))
}

func TestUnknownAndRestart(t *testing.T) {
	f, g := provisionSetup(t), NewWithT(t)
	f.cloud.reply = c.Unconfirmed("", context.DeadlineExceeded)
	res, err := f.service(t).Provision(t.Context(), f.target, "")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(res.Submitted).To(BeTrue())
	g.Expect(res.Observation.Phase()).To(Equal(task.Uncertain))
	g.Expect(f.journal.record.State).To(Equal(Claimed))
	// The controller restarted and bootstrap material is no longer available.
	g.Expect(f.api.Delete(t.Context(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: team, Name: configName}})).To(Succeed())
	res, err = f.service(t).Provision(t.Context(), f.target, "")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(res.Observation.Phase()).To(Equal(task.Uncertain))
	f.visible()
	res, err = f.service(t).Provision(t.Context(), f.target, "")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(res.Observation.Phase()).To(Equal(task.Confirmed))
	g.Expect(f.cloud.creates).To(HaveLen(1))
}

func TestExplicitRejectionAllowsSameIntent(t *testing.T) {
	f, g := provisionSetup(t), NewWithT(t)
	f.cloud.reply = c.NewReceipt(c.Rejected, "", c.RateLimited)
	p := f.service(t)
	first, err := p.Provision(t.Context(), f.target, "")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(first.Observation.Phase()).To(Equal(task.NotExecuted))
	g.Expect(f.journal.record.State).To(Equal(Rejected))
	f.cloud.reply = c.NewReceipt(c.Accepted, createJob, c.NoFailure)
	second, err := p.Provision(t.Context(), f.target, "")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(second.Observation.Phase()).To(Equal(task.PollTask))
	g.Expect(f.cloud.creates).To(HaveLen(2))
	g.Expect(f.cloud.creates[0]).To(Equal(f.cloud.creates[1]))
	f.visible()
	f.cloud.poll = c.NewReceipt(c.Completed, createJob, c.NoFailure)
	latest, err := p.Provision(t.Context(), f.target, second.Observation.TaskID())
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(latest.Observation.Phase()).To(Equal(task.Confirmed))
	g.Expect(f.cloud.calls).To(Equal([]string{lookupCall, createCall, lookupCall, createCall, "poll:" + createJob, lookupCall}))
}

func TestExistingVMClosesWriteGate(t *testing.T) {
	f, g := provisionSetup(t), NewWithT(t)
	f.visible()
	res, err := f.service(t).Provision(t.Context(), f.target, "")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(res.Observation.Phase()).To(Equal(task.Confirmed))
	g.Expect(f.journal.record.State).To(Equal(Claimed))
	f.cloud.instances = nil
	f.cloud.readFailure = c.NotFound
	_, err = f.service(t).Provision(t.Context(), f.target, "")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(f.cloud.creates).To(BeEmpty())
}

func TestProvisionDenials(t *testing.T) {
	for name, change := range map[string]func(*provisionFixture){
		"read failed":             func(f *provisionFixture) { f.journal.fail = true },
		"missing explicit permit": func(f *provisionFixture) { f.journal.record.State = 0 },
		"new intent":              func(f *provisionFixture) { f.journal.record.Intent.Operation.ID = "other-operation" },
		"wrong scope":             func(f *provisionFixture) { f.target.Scope.ConnectionID = "other-connection" },
		"stale machine":           func(f *provisionFixture) { f.target.MachineUID = "stale-machine" },
		"changed image":           func(f *provisionFixture) { f.journal.record.Parameters.ImageID = "other-image" },
		"denied":                  func(f *provisionFixture) { f.cloud.caps.Permissions[c.VMCreate] = c.Denied },
		"too large":               func(f *provisionFixture) { f.cloud.caps.MaxBootstrapBytes-- },
		"CAS discarded":           func(f *provisionFixture) { f.journal.drop = true },
	} {
		t.Run(name, func(t *testing.T) {
			f, g := provisionSetup(t), NewWithT(t)
			change(f)
			_, err := f.service(t).Provision(t.Context(), f.target, "")
			g.Expect(err).To(HaveOccurred())
			g.Expect(err.Error()).NotTo(ContainSubstring(sentinel))
			g.Expect(f.cloud.creates).To(BeEmpty())
		})
	}
}

func TestMissingPrerequisites(t *testing.T) {
	for _, missing := range []string{"binding", "bootstrap"} {
		t.Run(missing, func(t *testing.T) {
			f, g := provisionSetup(t), NewWithT(t)
			if missing == "binding" {
				var vm infrav1.ZStackMachine
				g.Expect(f.api.Get(t.Context(), f.target.Key, &vm)).To(Succeed())
				delete(vm.Annotations, infrav1.InstanceBindingAnnotation)
				g.Expect(f.api.Update(t.Context(), &vm)).To(Succeed())
			} else {
				g.Expect(f.api.Delete(t.Context(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: configName, Namespace: team}})).To(Succeed())
			}
			_, err := f.service(t).Provision(t.Context(), f.target, "")
			g.Expect(err).To(HaveOccurred())
			g.Expect(f.journal.record.State).To(Equal(Prepared))
			g.Expect(f.cloud.creates).To(BeEmpty())
		})
	}
}

func TestReadAmbiguityBlocksSubmission(t *testing.T) {
	for name, change := range map[string]func(*testCompute){
		"ambiguous":     func(s *testCompute) { s.instances = append(s.instances, s.instances[0]) },
		"wrong owner":   func(s *testCompute) { s.instances[0].Protected = false },
		"wrong address": func(s *testCompute) { s.instances[0].Addresses = nil },
		"invisible":     func(s *testCompute) { s.instances[0].State = c.NotVisible },
		"timeout":       func(s *testCompute) { s.instances = nil; s.readFailure = c.Timeout },
	} {
		t.Run(name, func(t *testing.T) {
			f, g := provisionSetup(t), NewWithT(t)
			f.visible()
			change(f.cloud)
			res, err := f.service(t).Provision(t.Context(), f.target, "")
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(res.Observation.Phase()).To(BeElementOf(task.Blocked, task.Uncertain))
			g.Expect(f.cloud.creates).To(BeEmpty())
		})
	}
}

func TestLocalAbortAfterClaim(t *testing.T) {
	f, g := provisionSetup(t), NewWithT(t)
	original := f.journal.record.Intent.Operation
	f.journal.afterClaim = func() { f.cloud.caps.Permissions[c.BootstrapDeliver] = c.Denied }
	result, err := f.service(t).Provision(t.Context(), f.target, "")
	g.Expect(err).To(MatchError(identity.ErrPermissionDenied))
	g.Expect(result.Submitted).To(BeFalse())
	g.Expect(f.cloud.creates).To(BeEmpty())
	g.Expect(f.journal.record.State).To(Equal(Rejected))
	f.journal.afterClaim = nil
	f.cloud.caps.Permissions[c.BootstrapDeliver] = c.Allowed
	result, err = f.service(t).Provision(t.Context(), f.target, "")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(result.Submitted).To(BeTrue())
	g.Expect(f.cloud.creates).To(Equal([]c.Operation{original}))
}

func TestLostCASNeverReopensClaim(t *testing.T) {
	for _, claimLost := range []bool{true, false} {
		f, g := provisionSetup(t), NewWithT(t)
		f.journal.lose = claimLost
		f.journal.lostReject = !claimLost
		f.cloud.reply = c.NewReceipt(c.Rejected, "", c.PermissionDenied)
		_, err := f.service(t).Provision(t.Context(), f.target, "")
		g.Expect(err).To(MatchError(ErrCreateConflict))
		g.Expect(f.journal.record.State).To(Equal(Claimed))
		f.journal.lose = false
		f.journal.lostReject = false
		_, err = f.service(t).Provision(t.Context(), f.target, "")
		g.Expect(err).NotTo(HaveOccurred())
		if claimLost {
			g.Expect(f.cloud.creates).To(BeEmpty())
		} else {
			g.Expect(f.cloud.creates).To(HaveLen(1))
		}
	}
}

func TestCreateOnlyPolicy(t *testing.T) {
	for _, stage := range []int{1, 2, 3} {
		f := provisionSetup(t)
		p := f.service(t)
		calls := 0
		p.AuthorizeCreate = func(_ context.Context, b c.Binding) c.Decision {
			calls++
			if b != f.journal.record.Intent.Operation.Binding {
				t.Fatal("incorrect binding")
			}
			if calls >= stage {
				return c.Denied
			}
			return c.Allowed
		}
		if _, err := p.Provision(t.Context(), f.target, ""); !errors.Is(err, identity.ErrAccessDenied) || len(f.cloud.creates) != 0 || calls != stage {
			t.Fatal("unauthorized submission")
		}
		if stage >= 2 && f.journal.record.State != Rejected {
			t.Fatal("local abort did not release claim")
		}
		f.journal.record.State = Claimed
		f.visible()
		if _, err := p.Provision(t.Context(), f.target, ""); err != nil || calls != stage || len(f.cloud.creates) != 0 {
			t.Fatal("expired logging proof prevented observation")
		}
	}
}
