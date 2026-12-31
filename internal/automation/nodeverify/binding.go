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

package nodeverify

import (
	"context"
	"slices"
	"time"

	coord "k8s.io/api/coordination/v1"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	a "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

func (cl *Client) verify(ctx context.Context, s Session, p platformReader) error {
	g := s.Grant
	t := g.Target
	subject := t.Subject
	d := subject.Delivery
	b := d.Create.Binding
	target := identity.BindingTarget{Key: t.Infrastructure, InfrastructureUID: subject.MachineInfrastructureUID,
		MachineUID: types.UID(b.MachineUID), ClusterUID: types.UID(b.ClusterUID), Scope: b.Scope}
	store := cl.site.Bindings
	authorize := store.Authorize
	store.Authorize = func(ctx context.Context, req identity.Request) (identity.Registration, error) {
		if req.ConnectionSecret.Name != g.ConnectionSecret {
			return identity.Registration{}, a.ErrGrant
		}
		return authorize(ctx, req)
	}
	// Use the non-deleting, resource-version-fenced form of the binding read.
	// The callback performs no dispatch.
	if g.RetiringWorker {
		if g.Mode != Registered || g.Access != gatewayAccess || store.CheckRetiringWorker(ctx, target, g.Operation) != nil {
			return a.ErrBinding
		}
	} else if store.WithCreateBinding(ctx, target, g.Operation, func(context.Context, c.Operation) error { return nil }) != nil {
		return a.ErrBinding
	}
	var z infra.ZStackMachine
	if store.Reader.Get(ctx, t.Infrastructure, &z) != nil || z.UID != target.InfrastructureUID || z.DeletionTimestamp != nil ||
		z.Spec.NetworkID != d.NetworkID || z.Spec.ImageID != d.ImageID || z.Annotations[infra.NodeUIDAnnotation] != string(subject.NodeUID) {
		return a.ErrBinding
	}
	if !claimed(&z, g) {
		return a.ErrBinding
	}
	owner := meta.GetControllerOf(&z)
	var machine clusterv1.Machine
	if owner == nil || owner.UID != target.MachineUID || store.Reader.Get(ctx, client.ObjectKey{Namespace: z.Namespace, Name: owner.Name}, &machine) != nil || !exclusive(ctx, store.Reader, &machine, z.Spec.ProviderID, g.RetiringWorker) {
		return a.ErrBinding
	}
	instance, err := p.lookup(ctx, g)
	if err != nil {
		return a.ErrPlatform
	}
	if !instance.Protected || instance.Binding != b || !instance.Running || instance.State != c.Present {
		return a.ErrBinding
	}
	return verifyNode(ctx, s, instance, &machine, z.Spec.ProviderID)
}
func verifyNode(ctx context.Context, s Session, instance c.Instance, machine *clusterv1.Machine, providerID string) error {
	g := s.Grant
	subject := g.Target.Subject
	var ns core.Namespace
	var list core.NodeList
	if s.Workload.Get(ctx, client.ObjectKey{Name: "kube-system"}, &ns) != nil || ns.UID != g.SystemUID || ns.DeletionTimestamp != nil ||
		s.Workload.List(ctx, &list) != nil || list.Continue != "" {
		return a.ErrBinding
	}
	check := identity.NodeEvidence{Operation: g.Operation, Instance: instance, Machine: machine, InfrastructureID: providerID, PinnedUID: subject.NodeUID}
	verify := check.Verify
	if g.RetiringWorker {
		verify = check.VerifyRetiringWorker
	}
	uid, reason := verify(list.Items)
	if reason != identity.VerifiedNode || uid != subject.NodeUID {
		return a.ErrBinding
	}
	for i := range list.Items {
		n := &list.Items[i]
		if n.UID != uid {
			continue
		}
		if n.Name != machine.Status.NodeRef.Name || n.Status.NodeInfo.BootID != subject.BootID || !fresh(ctx, s.Workload, n) {
			return a.ErrBinding
		}
		if g.Mode == Registered {
			if !g.Observer.check(ctx, s.Workload, n, instance.Addresses) {
				return a.ErrBinding
			}
		}
		if g.Mode == Pinned {
			addr := g.Endpoint.Addr().String()
			if !slices.Contains(instance.Addresses, addr) || !slices.Contains(n.Status.Addresses, core.NodeAddress{Type: core.NodeInternalIP, Address: addr}) {
				return a.ErrBinding
			}
		}
		return nil
	}
	return a.ErrBinding
}

func fresh(ctx context.Context, r client.Reader, n *core.Node) bool {
	var l coord.Lease
	if r.Get(ctx, client.ObjectKey{Namespace: "kube-node-lease", Name: n.Name}, &l) != nil || l.DeletionTimestamp != nil ||
		l.Spec.HolderIdentity == nil || *l.Spec.HolderIdentity != n.Name || l.Spec.RenewTime == nil || l.Spec.LeaseDurationSeconds == nil ||
		len(l.OwnerReferences) != 1 {
		return false
	}
	owner := l.OwnerReferences[0]
	age := time.Since(l.Spec.RenewTime.Time)
	return owner.Kind == "Node" && owner.APIVersion == "v1" && owner.Name == n.Name && owner.UID == n.UID &&
		age >= 0 && age < min(60*time.Second, time.Duration(*l.Spec.LeaseDurationSeconds)*time.Second)
}

// Pin the entire observed Machine version and reject claims even from
// deleting peers. An older successful Node UID pin cannot settle a new race.
func exclusive(ctx context.Context, r client.Reader, want *clusterv1.Machine, id string, retiring bool) bool {
	var machines clusterv1.MachineList
	if r.List(ctx, &machines, client.InNamespace(want.Namespace)) != nil || machines.Continue != "" {
		return false
	}
	found := false
	for i := range machines.Items {
		m := &machines.Items[i]
		if m.Spec.ClusterName != want.Spec.ClusterName {
			continue
		}
		if m.UID == want.UID {
			_, paused := m.Annotations[clusterv1.PausedAnnotation]
			_, external := m.Annotations[clusterv1.ManagedByAnnotation]
			found = !paused && !external && m.Name == want.Name && m.ResourceVersion == want.ResourceVersion && ((!retiring && m.DeletionTimestamp == nil) || (retiring && identity.RetiringWorker(m))) && m.Status.NodeRef == want.Status.NodeRef && m.Spec.ProviderID == id
		} else if m.Spec.ProviderID == id || m.Status.NodeRef == want.Status.NodeRef {
			return false
		}
	}
	return found
}

func claimed(z *infra.ZStackMachine, g Grant) bool {
	r, err := vm.ReadCreateRecord(z)
	return err == nil && r.State == vm.Claimed && r.Delivery == g.Target.Subject.Delivery.Version && r.Parameters == z.Spec.MachineParameters && r.Intent.Operation == g.Operation && r.ConnectionSecret == g.ConnectionSecret
}
