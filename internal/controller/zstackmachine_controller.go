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
	"net/netip"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/task"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

const machineKind = "Machine"

// ZStackMachineReconciler never uses cached objects as write authority.
type ZStackMachineReconciler struct {
	client.Client
	Scheme              *runtime.Scheme
	APIReader           client.Reader
	CheckMachine        func(context.Context, *clusterv1.Cluster, *infrav1.ZStackCluster, *clusterv1.Machine, *infrav1.ZStackMachine) (context.Context, error)
	Authorize           identity.Authorize
	AuthorizeCreate     func(context.Context, c.Binding) c.Decision
	AuthorizeRetirement func(context.Context, c.Binding) c.Decision
	Sessions            *identity.Pool
	Cleanup             vm.CleanupChannel
	CleanupFor          func(context.Context) vm.CleanupChannel
	ConfirmHandoff      HandoffVerifier
	RecheckHandoff      HandoffRecheck
	Resolve             network.Resolve
	Nodes               func(context.Context, *clusterv1.Cluster, *infrav1.ZStackCluster) ([]corev1.Node, error)
}

// +kubebuilder:rbac:groups=infrastructure.cluster.x-k8s.io,resources=zstackmachines,verbs=get;list;watch;patch
// +kubebuilder:rbac:groups=infrastructure.cluster.x-k8s.io,resources=zstackmachines/status,verbs=patch
// +kubebuilder:rbac:groups=infrastructure.cluster.x-k8s.io,resources=zstackmachines/finalizers,verbs=update
// +kubebuilder:rbac:groups=cluster.x-k8s.io,resources=machines,verbs=get;list;watch
// +kubebuilder:rbac:groups=bootstrap.cluster.x-k8s.io,resources=kubeadmconfigs,verbs=get
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get

func (r *ZStackMachineReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	retry := ctrl.Result{RequeueAfter: clusterRetry}
	if r.APIReader == nil || r.CheckMachine == nil || r.Authorize == nil || r.Sessions == nil {
		return retry, nil
	}
	var obj infrav1.ZStackMachine
	if err := r.APIReader.Get(ctx, req.NamespacedName, &obj); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if clusterPaused(&obj) {
		return ctrl.Result{}, nil
	}
	if obj.DeletionTimestamp != nil {
		return r.deleteMachine(ctx, &obj)
	}
	parents, err := r.parents(ctx, &obj)
	if err != nil {
		return retry, nil
	}
	ctx, err = r.CheckMachine(ctx, &parents.owner, &parents.infra, &parents.machine, &obj)
	if err != nil || ctx == nil {
		return retry, nil
	}
	journal, err := r.prepare(ctx, &obj, parents)
	if err != nil {
		return retry, nil
	}
	record, err := journal.Load(ctx, journal.target)
	if err != nil {
		return retry, nil
	}
	bootstrap := vm.BootstrapSource{Reader: r.APIReader}
	// Recovery is read-only and must survive deletion of the consumed Secret.
	if record.State != vm.Claimed && bootstrap.CheckReference(ctx, record.Intent.Operation, client.ObjectKeyFromObject(&parents.machine)) != nil {
		return retry, r.waiting(ctx, journal, "WaitingForBootstrap")
	}
	service := vm.Provisioner{AuthorizeCreate: r.AuthorizeCreate, Bindings: journal.store, Sessions: r.Sessions, Bootstrap: bootstrap, Journal: journal}
	var hint string
	if o := obj.Status.Operation; o != nil && o.ID == record.Intent.Operation.ID {
		hint = o.TaskID
	}
	result, err := service.Provision(ctx, journal.target, hint)
	if err != nil {
		return retry, r.waiting(ctx, journal, "ProvisioningBlocked")
	}
	return r.publishMachine(ctx, journal, result.Observation)
}

type machineParents struct {
	machine clusterv1.Machine
	owner   clusterv1.Cluster
	infra   infrav1.ZStackCluster
}

func (r *ZStackMachineReconciler) parents(ctx context.Context, obj *infrav1.ZStackMachine) (machineParents, error) {
	var p machineParents
	ref := metav1.GetControllerOf(obj)
	if ref == nil || ref.APIVersion != clusterv1.GroupVersion.String() || ref.Kind != machineKind || ref.Name == "" {
		return p, identity.ErrOwnerMismatch
	}
	key := client.ObjectKey{Namespace: obj.Namespace, Name: ref.Name}
	if r.APIReader.Get(ctx, key, &p.machine) != nil || ref.UID != p.machine.UID || p.machine.Spec.ClusterName == "" {
		return p, identity.ErrOwnerMismatch
	}
	key.Name = p.machine.Spec.ClusterName
	if r.APIReader.Get(ctx, key, &p.owner) != nil || (p.owner.Spec.Paused != nil && *p.owner.Spec.Paused) {
		return p, identity.ErrOwnerMismatch
	}
	targets := clusterRequests(ctx, &p.owner)
	if len(targets) != 1 || r.APIReader.Get(ctx, targets[0].NamespacedName, &p.infra) != nil {
		return p, identity.ErrOwnerMismatch
	}
	for _, o := range []client.Object{&p.owner, &p.machine, &p.infra} {
		if clusterPaused(o) || (obj.DeletionTimestamp == nil && o.GetDeletionTimestamp() != nil) {
			return p, identity.ErrOwnerMismatch
		}
	}
	return p, nil
}

// Commit the protected identity before resolving the reservation. Preparing
// the first intent must not require a pre-existing FirstCreate or bootstrap.
func (r *ZStackMachineReconciler) prepare(ctx context.Context, obj *infrav1.ZStackMachine, p machineParents) (*machineJournal, error) {
	spec := p.infra.Spec
	reg, err := r.Authorize(ctx, identity.Request{Namespace: obj.Namespace, Platform: c.Platform(spec.Platform), Project: spec.Project, NetworkID: spec.NetworkID, ConnectionSecret: client.ObjectKey{Namespace: obj.Namespace, Name: spec.ConnectionSecret}})
	if err != nil {
		return nil, identity.ErrAccessDenied
	}
	target := identity.BindingTarget{Key: client.ObjectKeyFromObject(obj), InfrastructureUID: obj.UID, MachineUID: p.machine.UID, ClusterUID: p.owner.UID, Scope: reg.Scope}
	store := identity.BindingStore{Reader: r.APIReader, Writer: r.Client, Authorize: r.Authorize}
	op, err := store.Ensure(ctx, target)
	if err != nil {
		return nil, err
	}
	key := network.Key{Scope: reg.Scope, ClusterUID: string(target.ClusterUID), NetworkID: spec.NetworkID}
	record := vm.CreateRecord{Intent: task.Intent{Operation: op}, ConnectionSecret: spec.ConnectionSecret, Parameters: obj.Spec.MachineParameters, State: vm.Prepared}
	_, control := p.machine.Labels[clusterv1.MachineControlPlaneLabel]
	if spec.EndpointPolicy == infrav1.EndpointManaged && control {
		if r.Resolve == nil {
			return nil, identity.ErrAccessDenied
		}
		res, reason := r.Resolve(ctx, key)
		if reason != c.NoFailure || res.Key != key || !res.Endpoint.IsValid() || (res.FirstCreate != (c.Operation{}) && res.FirstCreate != op) {
			return nil, identity.ErrAccessDenied
		}
		record.Intent.FixedIP = res.Endpoint.Host
	}
	j := &machineJournal{store: store, target: target, expected: record, parents: p}
	if err = j.ensure(ctx); err != nil {
		return nil, err
	}
	if !p.ready(key) {
		return nil, identity.ErrBindingUnavailable
	}
	if spec.EndpointPolicy == infrav1.EndpointManaged {
		if r.Resolve == nil {
			return nil, identity.ErrAccessDenied
		}
		res, reason := r.Resolve(ctx, key)
		b, _, _ := cluster.ReadBinding(&p.infra, p.owner.UID)
		if reason != c.NoFailure || res.Key != key || res.Endpoint != b.Endpoint || res.ID != b.ReservationID ||
			res.FirstCreate.Check(key.Scope, c.Create) != c.NoFailure || res.FirstCreate.Binding.ClusterUID != key.ClusterUID ||
			(control && res.FirstCreate != op) || (!control && res.FirstCreate.Binding.MachineUID == op.Binding.MachineUID) {
			return nil, identity.ErrBindingImmutable
		}
	}
	return j, nil
}

func (p *machineParents) ready(key network.Key) bool {
	b, found, err := cluster.ReadBinding(&p.infra, p.owner.UID)
	cond := meta.FindStatusCondition(p.infra.Status.Conditions, clusterv1.ReadyCondition)
	initialized := p.infra.Status.Initialization.Provisioned
	return found && err == nil && b.Key == key && controllerutil.ContainsFinalizer(&p.infra, ClusterFinalizer) &&
		initialized != nil && *initialized && cond != nil && cond.ObservedGeneration == p.infra.Generation && cond.Status == metav1.ConditionTrue &&
		(b.Policy != infrav1.EndpointExternal || b.Endpoint == p.owner.Spec.ControlPlaneEndpoint)
}

func (r *ZStackMachineReconciler) waiting(ctx context.Context, j *machineJournal, reason string) error {
	obj, _, err := j.read(ctx)
	if err != nil {
		return nil
	}
	return r.machineStatus(ctx, obj, reason, nil, nil, "")
}

func (r *ZStackMachineReconciler) publishMachine(ctx context.Context, j *machineJournal, obs task.Observation) (ctrl.Result, error) {
	retry := ctrl.Result{RequeueAfter: clusterRetry}
	obj, record, err := j.read(ctx)
	if err != nil {
		return retry, nil
	}
	phase := [...]string{"Uncertain", "Polling", "Verifying", "Rejected", "Confirmed", "Blocked"}[obs.Phase()]
	op := record.Intent.Operation
	receipt := &infrav1.OperationReceipt{Type: "Create", ID: op.ID, TaskID: obs.TaskID(), Phase: phase, LastTransitionTime: metav1.Now()}
	if old := obj.Status.Operation; old != nil && old.ID == receipt.ID && old.Phase == phase && old.TaskID == receipt.TaskID {
		receipt.LastTransitionTime = old.LastTransitionTime
	}
	if next := obs.NextCheck(); !next.IsZero() {
		retry.RequeueAfter = max(time.Second, time.Until(next))
	}
	instance, ok := obs.Instance(record.Intent)
	if !ok || record.State != vm.Claimed {
		return retry, r.machineStatus(ctx, obj, "Provisioning"+phase, receipt, nil, "")
	}
	addresses := internalAddresses(instance.Addresses)
	if len(addresses) == 0 {
		if err := r.machineStatus(ctx, obj, "WaitingForAddress", receipt, nil, ""); err != nil {
			return retry, err
		}
		return r.observeCleanup(ctx, j, obj, "", retry)
	}
	if obj.Spec.ProviderID == "" {
		patch := client.MergeFromWithOptions(obj.DeepCopy(), client.MergeFromWithOptimisticLock{})
		obj.Spec.ProviderID = identity.ProviderID(op.Binding)
		if err := r.Patch(ctx, obj, patch); err != nil {
			return retry, err
		}
	}
	// CAPI needs initialization and providerID before it can set NodeRef.
	// Commit both independently of workload API availability.
	if err := r.machineStatus(ctx, obj, "Provisioned", receipt, addresses, instance.Binding.VMUUID); err != nil {
		return retry, err
	}
	return r.reconcileNodeIdentity(ctx, j, obj, instance)
}

func internalAddresses(raw []string) clusterv1.MachineAddresses {
	var out clusterv1.MachineAddresses
	for _, s := range raw {
		ip, err := netip.ParseAddr(s)
		if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() {
			return nil
		}
		out = append(out, clusterv1.MachineAddress{Type: clusterv1.MachineInternalIP, Address: s})
	}
	return out
}

func (r *ZStackMachineReconciler) machineStatus(ctx context.Context, obj *infrav1.ZStackMachine, reason string, receipt *infrav1.OperationReceipt, addresses clusterv1.MachineAddresses, uuid string) error {
	before := obj.DeepCopy()
	cond := metav1.Condition{Type: clusterv1.ReadyCondition, ObservedGeneration: obj.Generation, Status: metav1.ConditionFalse, Reason: reason}
	if receipt != nil {
		obj.Status.Operation = receipt
	}
	if len(addresses) > 0 {
		obj.Status.Addresses = addresses
		obj.Status.VMUUID = uuid
		obj.Status.Initialization.Provisioned = new(true)
		cond.Status = metav1.ConditionTrue
	} else {
		if meta.FindStatusCondition(obj.Status.Conditions, NodeIdentityVerified) != nil {
			meta.SetStatusCondition(&obj.Status.Conditions, identityCondition(obj, metav1.ConditionUnknown, "InstanceUnverified"))
		}
		// A past successful read does not establish current channel safety.
		if reason != "WaitingForAddress" && meta.IsStatusConditionTrue(obj.Status.Conditions, BootstrapCleanupComplete) {
			meta.SetStatusCondition(&obj.Status.Conditions, cleanupCondition(obj, vm.CleanupUnverified))
		}
	}
	meta.SetStatusCondition(&obj.Status.Conditions, cond)
	if equality.Semantic.DeepEqual(before.Status, obj.Status) {
		return nil
	}
	return r.Status().Patch(ctx, obj, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{}))
}

func machineRequests(_ context.Context, obj client.Object) []ctrl.Request {
	m, ok := obj.(*clusterv1.Machine)
	if !ok {
		return nil
	}
	ref := m.Spec.InfrastructureRef
	if ref.Kind != "ZStackMachine" || ref.APIGroup != infrav1.GroupVersion.Group || ref.Name == "" {
		return nil
	}
	return []ctrl.Request{{NamespacedName: client.ObjectKey{Namespace: m.Namespace, Name: ref.Name}}}
}

func (r *ZStackMachineReconciler) relatedMachines(ctx context.Context, obj client.Object) []ctrl.Request {
	name := obj.GetName()
	if infra, ok := obj.(*infrav1.ZStackCluster); ok {
		ref := clusterOwner(infra)
		if ref == nil {
			return nil
		}
		name = ref.Name
	}
	var list clusterv1.MachineList
	if r.List(ctx, &list, client.InNamespace(obj.GetNamespace())) != nil {
		return nil
	}
	var out []ctrl.Request
	for i := range list.Items {
		if list.Items[i].Spec.ClusterName == name {
			out = append(out, machineRequests(ctx, &list.Items[i])...)
		}
	}
	return out
}

// Secrets and external bootstrap objects are read only through APIReader.
// Periodic requeues cover missing dependencies without Secret list/watch.
func (r *ZStackMachineReconciler) SetupWithManager(mgr ctrl.Manager) error {
	r.APIReader = mgr.GetAPIReader()
	return ctrl.NewControllerManagedBy(mgr).
		For(&infrav1.ZStackMachine{}).
		Watches(&clusterv1.Machine{}, handler.EnqueueRequestsFromMapFunc(machineRequests)).
		Watches(&clusterv1.Cluster{}, handler.EnqueueRequestsFromMapFunc(r.relatedMachines)).
		Watches(&infrav1.ZStackCluster{}, handler.EnqueueRequestsFromMapFunc(r.relatedMachines)).
		Named("zstackmachine").Complete(r)
}
