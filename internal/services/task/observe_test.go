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
package task_test

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/zstack"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/task"
)

const (
	vmID     = "11111111111111111111111111111111"
	jobID    = "22222222222222222222222222222222"
	reserved = "10.20.0.10"
)

func intent(action c.Action) task.Intent {
	scope := c.Scope{Platform: c.Cloud, Namespace: "team-a", ConnectionID: "connection-a", Project: "project-a"}
	binding := c.Binding{Scope: scope, ClusterUID: "cluster-a", MachineUID: "worker-a", VMUUID: vmID}
	return task.Intent{Operation: c.Operation{Binding: binding, Action: action, ID: "intent-a"}}
}

func capabilities(i task.Intent) c.Capabilities {
	return c.Capabilities{Scope: i.Operation.Binding.Scope, TaskQuery: c.Allowed, Permissions: map[c.Permission]c.Decision{c.OperationRead: c.Allowed}}
}

type backend struct {
	queried    []string
	operations []c.Operation
	lookups    []c.Binding
	poll       c.Receipt
	instances  []c.Instance
	reason     c.Reason
	writes     int
}

func (b *backend) QueryTask(_ context.Context, op c.Operation, id string) c.Receipt {
	b.queried = append(b.queried, id)
	b.operations = append(b.operations, op)
	return b.poll
}
func (b *backend) LookupVM(_ context.Context, binding c.Binding) ([]c.Instance, c.Reason) {
	b.lookups = append(b.lookups, binding)
	return b.instances, b.reason
}
func (b *backend) CreateVM(context.Context, c.CreateRequest) c.Receipt {
	b.writes++
	return c.Receipt{}
}
func (b *backend) RetireVM(context.Context, c.Operation) c.Receipt { b.writes++; return c.Receipt{} }

func TestSubmissionBranches(t *testing.T) {
	i := intent(c.Create)
	now := time.Unix(1000, 0)
	for _, tc := range []struct {
		name    string
		receipt c.Receipt
		phase   task.Phase
	}{
		{"immediate", c.NewReceipt(c.Completed, "", c.NoFailure), task.VerifyInstance},
		{"asynchronous", c.NewReceipt(c.Accepted, jobID, c.NoFailure), task.PollTask},
		{"timeout", c.Unconfirmed("", context.DeadlineExceeded), task.Uncertain},
		{"lost", c.Receipt{}, task.Uncertain},
		{"unconfirmed rejection", c.NewReceipt(c.Rejected, "", c.Timeout), task.Uncertain},
		{"conflicting submission", c.NewReceipt(c.Unknown, "", c.Conflict), task.Blocked},
		{"explicit rejection", c.NewReceipt(c.Rejected, "", c.PermissionDenied), task.NotExecuted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := NewWithT(t)
			o := task.Begin(i, tc.receipt, now)
			g.Expect(o.Phase()).To(Equal(tc.phase))
			b := &backend{}
			next := o.Observe(t.Context(), b, capabilities(i), i, now)
			if tc.phase == task.NotExecuted || tc.phase == task.PollTask || tc.phase == task.Blocked {
				g.Expect(next).To(Equal(o))
				g.Expect(b.lookups).To(BeEmpty())
			} else {
				g.Expect(next.Phase()).To(Equal(task.Uncertain))
				g.Expect(b.lookups).To(Equal([]c.Binding{i.Operation.Binding}))
			}
			g.Expect(b.writes).To(BeZero())
		})
	}
}

func TestTaskThenInstance(t *testing.T) {
	g, ctx := NewWithT(t), t.Context()
	i := intent(c.Create)
	i.FixedIP = reserved
	caps := capabilities(i)
	now := time.Unix(1000, 0)
	accepted := c.NewReceipt(c.Accepted, jobID, c.NoFailure)
	o := task.Begin(i, accepted, now)
	b := &backend{poll: accepted}
	for range 2 {
		g.Expect(o.NextCheck().Sub(now)).To(BeNumerically(">=", 5*time.Second))
		g.Expect(o.NextCheck().Sub(now)).To(BeNumerically("<=", 15*time.Second))
		now = o.NextCheck()
		o = o.Observe(ctx, b, caps, i, now)
		g.Expect(o.Phase()).To(Equal(task.PollTask))
		g.Expect(b.lookups).To(BeEmpty())
	}
	b.poll = c.NewReceipt(c.Completed, jobID, c.NoFailure)
	o = o.Observe(ctx, b, caps, i, o.NextCheck())
	g.Expect(o.Phase()).To(Equal(task.Uncertain))
	g.Expect(b.queried).To(Equal([]string{jobID, jobID, jobID}))
	g.Expect(b.operations).To(Equal([]c.Operation{i.Operation, i.Operation, i.Operation}))
	g.Expect(b.lookups).To(HaveLen(1))
	b.instances = []c.Instance{{State: c.Present, Binding: i.Operation.Binding, Protected: true, Addresses: []string{reserved}}}
	o = o.Observe(ctx, b, caps, i, o.NextCheck())
	g.Expect(o.Phase()).To(Equal(task.Confirmed))
	g.Expect(b.queried).To(HaveLen(3))
	got, ok := o.Instance(i)
	g.Expect(ok).To(BeTrue())
	got.Addresses[0] = "changed"
	b.instances[0].Addresses[0] = "also-changed"
	got, _ = o.Instance(i)
	g.Expect(got.Addresses).To(Equal([]string{reserved}))
	i.FixedIP = ""
	_, ok = o.Instance(i)
	g.Expect(ok).To(BeFalse())
	g.Expect(b.writes).To(BeZero())
}

func TestDelayedVisibility(t *testing.T) {
	g, ctx := NewWithT(t), t.Context()
	i := intent(c.Create)
	now := time.Unix(1000, 0)
	b := &backend{reason: c.NotFound}
	o := task.Resume(i, "")
	for n := range 12 {
		o = o.Observe(ctx, b, capabilities(i), i, now)
		g.Expect(o.Phase()).To(Equal(task.Uncertain))
		g.Expect(o.NextCheck().Sub(now)).To(BeNumerically(">=", 10*time.Second<<min(n, 5)))
		g.Expect(o.NextCheck().Sub(now)).To(BeNumerically("<=", 325*time.Second))
		now = o.NextCheck()
		g.Expect(o.Observe(ctx, b, capabilities(i), i, now.Add(-time.Nanosecond))).To(Equal(o))
		g.Expect(b.lookups).To(HaveLen(n + 1))
	}
	vm := c.Instance{Binding: i.Operation.Binding, State: c.Present, Protected: true}
	b.instances, b.reason = []c.Instance{vm, vm}, c.NoFailure
	o = o.Observe(ctx, b, capabilities(i), i, now)
	g.Expect(o.Phase()).To(Equal(task.Blocked))
	g.Expect(o.Reason()).To(Equal(c.Conflict))
	g.Expect(b.queried).To(BeEmpty())
	g.Expect(b.writes).To(BeZero())
}

func TestEvidence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		action c.Action
		state  c.InstanceState
		phase  task.Phase
	}{
		{"creation", c.Create, c.Present, task.Confirmed},
		{"not visible", c.Create, c.NotVisible, task.Uncertain},
		{"unexpected recycle", c.Create, c.InRecycleBin, task.Blocked},
		{"unexpected removal", c.Create, c.ConfirmedRemoved, task.Blocked},
		{"live after retirement", c.Retire, c.Present, task.Uncertain},
		{"recycled", c.Retire, c.InRecycleBin, task.Confirmed},
		{"removed with proof", c.Retire, c.ConfirmedRemoved, task.Confirmed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := NewWithT(t)
			i := intent(tc.action)
			vm := c.Instance{State: tc.state, Binding: i.Operation.Binding, Protected: true}
			b := &backend{instances: []c.Instance{vm}}
			o := task.Resume(i, "").Observe(t.Context(), b, capabilities(i), i, time.Now())
			g.Expect(o.Phase()).To(Equal(tc.phase))
			got, ok := o.Instance(i)
			g.Expect(ok).To(Equal(tc.phase == task.Confirmed))
			if ok {
				g.Expect(got).To(Equal(vm))
			}
			g.Expect(b.lookups).To(Equal([]c.Binding{i.Operation.Binding}))
			g.Expect(b.queried).To(BeEmpty())
			g.Expect(b.writes).To(BeZero())
		})
	}
}

func TestOwnershipConflicts(t *testing.T) {
	for name, change := range map[string]func(*c.Instance){
		"unprotected":             func(vm *c.Instance) { vm.Protected = false },
		"wrong connection":        func(vm *c.Instance) { vm.Binding.Scope.ConnectionID = "other-connection" },
		"wrong project":           func(vm *c.Instance) { vm.Binding.Scope.Project = "other-project" },
		"stale cluster":           func(vm *c.Instance) { vm.Binding.ClusterUID = "other-cluster" },
		"same IP different owner": func(vm *c.Instance) { vm.Binding.MachineUID = "other-machine" },
		"different UUID":          func(vm *c.Instance) { vm.Binding.VMUUID = "other-vm" },
		"no fixed IP":             func(vm *c.Instance) { vm.Addresses = nil },
		"different IP":            func(vm *c.Instance) { vm.Addresses = []string{"10.20.0.11"} },
		"multiple IPs":            func(vm *c.Instance) { vm.Addresses = []string{reserved, "10.20.0.12"} },
	} {
		t.Run(name, func(t *testing.T) {
			g := NewWithT(t)
			i := intent(c.Create)
			i.FixedIP = reserved
			vm := c.Instance{State: c.Present, Binding: i.Operation.Binding, Protected: true, Addresses: []string{reserved}}
			change(&vm)
			b := &backend{instances: []c.Instance{vm}}
			o := task.Resume(i, "").Observe(t.Context(), b, capabilities(i), i, time.Now())
			g.Expect(o.Phase()).To(Equal(task.Blocked))
			g.Expect(o.Reason()).To(Equal(c.Conflict))
			_, ok := o.Instance(i)
			g.Expect(ok).To(BeFalse())
			g.Expect(b.writes).To(BeZero())
		})
	}
}

func TestPollErrors(t *testing.T) {
	for _, tc := range []struct {
		name  string
		poll  c.Receipt
		phase task.Phase
	}{
		{"expired job", c.NewReceipt(c.Unknown, jobID, c.NotFound), task.Confirmed},
		{"unsupported query", c.NewReceipt(c.Unknown, jobID, c.Unsupported), task.Confirmed},
		{"timeout", c.Unconfirmed(jobID, context.DeadlineExceeded), task.Confirmed},
		{"rate limited", c.NewReceipt(c.Unknown, jobID, c.RateLimited), task.Uncertain},
		{"wrong task", c.NewReceipt(c.Completed, "other-task", c.NoFailure), task.Blocked},
		{"query rejected", c.NewReceipt(c.Rejected, "", c.InvalidRequest), task.Blocked},
		{"permission revoked", c.NewReceipt(c.Unknown, jobID, c.PermissionDenied), task.Blocked},
		{"conflicting marker", c.NewReceipt(c.Unknown, jobID, c.Conflict), task.Blocked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := NewWithT(t)
			i := intent(c.Create)
			vm := c.Instance{State: c.Present, Binding: i.Operation.Binding, Protected: true}
			b := &backend{poll: tc.poll, instances: []c.Instance{vm}}
			o := task.Resume(i, jobID).Observe(t.Context(), b, capabilities(i), i, time.Now())
			g.Expect(o.Phase()).To(Equal(tc.phase))
			g.Expect(b.queried).To(Equal([]string{jobID}))
			if tc.phase == task.Confirmed {
				g.Expect(b.lookups).To(HaveLen(1))
			} else {
				g.Expect(b.lookups).To(BeEmpty())
			}
			g.Expect(b.writes).To(BeZero())
		})
	}
}

func TestInvalidContextStopsReads(t *testing.T) {
	g, ctx := NewWithT(t), t.Context()
	i := intent(c.Create)
	o := task.Resume(i, jobID)
	b := &backend{}
	changed := i
	changed.Operation.ID = "unrelated"
	caps := capabilities(i)
	g.Expect(o.Observe(ctx, b, caps, changed, time.Now()).Reason()).To(Equal(c.Conflict))
	caps.Scope.Namespace = "elsewhere"
	g.Expect(o.Observe(ctx, b, caps, i, time.Now()).Reason()).To(Equal(c.ScopeMismatch))
	caps = capabilities(i)
	caps.Permissions[c.OperationRead] = c.Denied
	g.Expect(o.Observe(ctx, b, caps, i, time.Now()).Reason()).To(Equal(c.PermissionDenied))
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	g.Expect(o.Observe(canceled, b, capabilities(i), i, time.Now()).Reason()).To(Equal(c.Timeout))
	g.Expect(b.lookups).To(BeEmpty())
	g.Expect(b.queried).To(BeEmpty())
}

type secrets struct {
	client.Reader
	cert []byte
}

func (s secrets) Get(_ context.Context, key client.ObjectKey, obj client.Object, _ ...client.GetOption) error {
	secret := obj.(*corev1.Secret)
	secret.ObjectMeta = metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace, UID: types.UID(key.Name), ResourceVersion: "1"}
	if key.Name == "ca" {
		secret.Data = map[string][]byte{"ca.crt": s.cert}
	} else {
		secret.Data = map[string][]byte{"credentials": []byte(`{"accountName":"demo","userName":"worker","password":"synthetic"}`)}
	}
	return nil
}

// Exercise the actual Cloud lifecycle adapter over local TLS. Detached polling
// is unavailable, so both results must come from exact VM and ownership reads.
func TestCloudLifecycle(t *testing.T) {
	const account = "33333333333333333333333333333333"
	const network = "44444444444444444444444444444444"
	i := intent(c.Create)
	i.FixedIP = reserved
	scope := i.Operation.Binding.Scope
	var lookups atomic.Int32
	profile := zstack.Profile{Scope: scope, NetworkID: network, AccountUUID: account, ProtectedBindings: true, MaxBootstrapBytes: 1024, APIs: map[c.Permission][]string{}}
	permissions := map[string]string{}
	for _, p := range []c.Permission{c.ScopeRead, c.CatalogUse, c.BootstrapDeliver, c.VMCreate, c.OperationRead, c.VMRetire} {
		profile.APIs[p] = []string{string(p)}
		permissions[string(p)] = "Allow"
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "PUT /zstack/v1/accounts/users/login":
			_, _ = fmt.Fprintf(w, `{"inventory":{"uuid":%q,"accountUuid":%q,"userUuid":%q}}`, jobID, account, account)
		case "PUT /zstack/v1/accounts/permissions/actions":
			if err := json.NewEncoder(w).Encode(map[string]any{"inventory": permissions}); err != nil {
				t.Error(err)
			}
		case "GET /zstack/v1/l3-networks":
			_, _ = fmt.Fprintf(w, `{"inventories":[{"uuid":%q,"state":"Enabled","networkServices":[
    {"l3NetworkUuid":%q,"networkServiceProviderUuid":"provider","networkServiceType":"DHCP"},
    {"l3NetworkUuid":%q,"networkServiceProviderUuid":"provider","networkServiceType":"Userdata"}]}]}`, network, network, network)
		case "GET /zstack/v1/vm-instances":
			if r.URL.Query().Get("q") != "uuid="+vmID {
				t.Error("not an exact binding lookup")
			}
			state := "Running"
			if lookups.Add(1) > 1 {
				state = "Destroyed"
			}
			_, _ = fmt.Fprintf(w, `{"inventories":[{"uuid":%q,"state":%q,"vmNics":[{"vmInstanceUuid":%q,"l3NetworkUuid":%q,"ip":%q}]}]}`, vmID, state, vmID, network, reserved)
		case "GET /zstack/v1/accounts/resources/refs":
			_, _ = fmt.Fprintf(w, `{"inventories":[{"resourceUuid":%q,"resourceType":"VmInstanceVO","accountUuid":%q}]}`, vmID, account)
		case "GET /zstack/v1/user-tags":
			_, _ = fmt.Fprintf(w, `{"inventories":[{"resourceUuid":%q,"resourceType":"VmInstanceVO","tag":"capz-owner::cluster-a::worker-a"}]}`, vmID)
		default:
			t.Error("unexpected adapter call or attempted write")
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer srv.Close()
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	reg := identity.Registration{Scope: scope, Tenant: "team", VersionVerified: true, Endpoint: srv.URL,
		Credential: client.ObjectKey{Namespace: scope.Namespace, Name: "cloud-a"}, CA: client.ObjectKey{Namespace: scope.Namespace, Name: "ca"}}
	open := zstack.NewLifecycleOpen(func(context.Context, c.Scope, string, string) zstack.Profile { return profile }, zstack.Retirement{})
	pool, err := identity.NewPool(secrets{cert: cert}, func(context.Context, identity.Request) (identity.Registration, error) { return reg, nil }, open, 5*time.Second)
	g := NewWithT(t)
	g.Expect(err).NotTo(HaveOccurred())
	req := identity.Request{Namespace: scope.Namespace, Platform: scope.Platform, Project: scope.Project, NetworkID: network, ConnectionSecret: reg.Credential, Bound: &scope}
	for _, state := range []c.InstanceState{c.Present, c.InRecycleBin} {
		if state == c.InRecycleBin {
			i = intent(c.Retire)
			i.Operation.ID = "retire-a"
		}
		g.Expect(pool.WithSession(t.Context(), req, func(ctx context.Context, compute c.Compute) {
			caps, reason := compute.Capabilities(ctx, scope, network)
			g.Expect(reason).To(Equal(c.NoFailure))
			g.Expect(caps.TaskQuery).To(Equal(c.Denied))
			result := task.Resume(i, jobID).Observe(ctx, compute, caps, i, time.Now())
			vm, ok := result.Instance(i)
			g.Expect(ok).To(BeTrue())
			g.Expect(vm.State).To(Equal(state))
		})).To(Succeed())
	}
	g.Expect(lookups.Load()).To(Equal(int32(2)))
}
