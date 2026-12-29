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

package lease

import (
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"time"

	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"
	strict "sigs.k8s.io/json"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	d "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
)

// Authority is the upstream approval.Resolver, rechecked on every CAS attempt.
type Authority interface {
	CheckCurrent(context.Context, *approval.Plan) error
}

// Manager must use an uncached reader and the same operator-controlled
// namespace across replicas and tenants. No automatic ledger creation.
type Manager struct {
	Reader          client.Reader
	Writer          client.Writer
	SystemNamespace string
	Authority       Authority
}

type ledger struct {
	Revision uint64              `json:"revision"`
	Holds    map[types.UID]Lease `json:"holds"`
}

const dataKey = "records.json"

var declarationDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Receipt links delivery.Submit's protected pin (Request digest and Cluster
// UID) to the original request UID and successful seven-object readback.
type Receipt struct {
	RequestUID  types.UID
	Declaration string
	d.Submission
}

func (l Lease) boundConsistently() bool {
	if l.ClusterUID == "" {
		return l.InfrastructureUID == "" && l.Declaration == ""
	}
	return l.InfrastructureUID != "" && declarationDigest.MatchString(l.Declaration)
}

func (m Manager) read(ctx context.Context, name string, out any) *core.ConfigMap {
	var cm core.ConfigMap
	if m.Reader == nil || m.SystemNamespace == "" || m.Reader.Get(ctx, client.ObjectKey{Namespace: m.SystemNamespace, Name: name}, &cm) != nil ||
		cm.UID == "" || cm.ResourceVersion == "" || cm.DeletionTimestamp != nil {
		return nil
	}
	unknown, err := strict.UnmarshalStrict([]byte(cm.Data[dataKey]), out)
	if err != nil || len(unknown) > 0 {
		return nil
	}
	return &cm
}

func (b ledger) valid() bool {
	if b.Holds == nil {
		return false
	}
	checked := map[types.UID]Lease{}
	for uid, l := range b.Holds {
		if uid == "" || uid != l.RequestUID || !l.valid() || l.BoundAt.IsZero() || !nonempty(l.ReservationRevision, l.Namespace, l.Name, l.PolicyUID, l.Endpoint, l.ConnectionSecret) ||
			!l.boundConsistently() || occupied(checked, l) {
			return false
		}
		checked[uid] = l
	}
	return true
}

func (m Manager) transact(ctx context.Context, change func(map[types.UID]Lease) (bool, error)) error {
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var b ledger
		cm := m.read(ctx, LedgerName, &b)
		if cm == nil || !b.valid() {
			return ErrLedger
		}
		dirty, err := change(b.Holds)
		if err != nil || !dirty {
			return err
		}
		if m.Writer == nil || !b.valid() {
			return ErrLedger
		}
		b.Revision++
		raw, err := json.Marshal(b)
		if err != nil {
			return ErrLedger
		}
		cm.Data[dataKey] = string(raw)
		if err = m.Writer.Update(ctx, cm); err != nil && !apierrors.IsConflict(err) {
			return ErrLedger
		}
		return err
	})
	if apierrors.IsConflict(err) {
		return ErrLedger
	}
	return err
}

func (m Manager) live(ctx context.Context, ref approval.Target, old Lease, deleting bool) (*infra.ZStackClusterRequest, error) {
	var obj infra.ZStackClusterRequest
	if ref.UID == "" || m.Reader.Get(ctx, ref.Key, &obj) != nil || obj.UID != ref.UID || (obj.DeletionTimestamp != nil) != deleting ||
		!slices.Contains(obj.Finalizers, infra.RequestFinalizer) {
		return nil, ErrOwner
	}
	owner, err := webhook.ReadRequestOwner(&obj)
	if err != nil || old.RequestUID != "" && (old.Namespace != obj.Namespace || old.Name != obj.Name || old.ConnectionID != owner.ConnectionID || old.PolicyUID != owner.PolicyUID) {
		return nil, ErrOwner
	}
	return &obj, nil
}

func (m Manager) active(ctx context.Context, p *approval.Plan, l Lease) error {
	obj, err := m.live(ctx, p.Target, l, false)
	if err != nil || obj.Generation != p.Generation || m.Authority == nil || !time.Now().Before(p.Approvals.ValidUntil) || m.Authority.CheckCurrent(ctx, p) != nil {
		return ErrOwner
	}
	return nil
}

// Reserve pins a listener to a request UID before Submit. A lost reply is
// resolved by rereading the same UID. No other listener may replace a hold.
func (m Manager) Reserve(ctx context.Context, p *approval.Plan) (Lease, error) {
	return m.reconcile(ctx, p, true, nil)
}

// Current is a read-only admission check. It never allocates on a miss.
func (m Manager) Current(ctx context.Context, p *approval.Plan) (Lease, error) {
	return m.reconcile(ctx, p, false, nil)
}

// Bind consumes only the trusted Submit receipt, never a status projection.
func (m Manager) Bind(ctx context.Context, p *approval.Plan, s Receipt) (Lease, error) {
	return m.reconcile(ctx, p, false, &s)
}

func (m Manager) reconcile(ctx context.Context, p *approval.Plan, allocate bool, s *Receipt) (Lease, error) {
	if p == nil {
		return Lease{}, ErrOwner
	}
	report, _ := VIPReport(site(p).Platform)
	if report == "" || p.Grant.Policy.EndpointMode != ExternalTCP || p.Request.Endpoint.Mode != ExternalTCP || p.Request.Endpoint.Port != port {
		return Lease{}, ErrMode
	}
	var result Lease
	err := m.transact(ctx, func(holds map[types.UID]Lease) (bool, error) {
		old, exists := holds[p.Target.UID]
		if !exists && (!allocate || !m.absent(ctx, p.Target.Key)) {
			return false, ErrOwner
		}
		l, err := m.choose(ctx, p, holds)
		if err != nil {
			return false, err
		}
		candidate := l
		if !exists || s != nil && old.ClusterUID == "" {
			l.BoundAt = time.Now().UTC()
		}
		if s != nil {
			if !s.matches(old) {
				return false, ErrOwner
			}
			l.ClusterUID, l.InfrastructureUID, l.Declaration = s.ClusterUID, s.InfrastructureUID, s.Declaration
		}
		if l.ClusterUID != "" && !m.matches(ctx, p.Target.Key, l) {
			return false, ErrOwner
		}
		if err = m.active(ctx, p, l); err != nil {
			return false, err
		}
		// Live request and site checks can take time. An expired or reassigned
		// delegation must not authorize a write from the earlier observation.
		refreshed, err := m.choose(ctx, p, holds)
		if err != nil || refreshed != candidate {
			return false, ErrEvidence
		}
		result = l
		holds[l.RequestUID] = l
		return old != l, nil
	})
	if err != nil {
		return Lease{}, err
	}
	return result, nil
}

func (s Receipt) matches(old Lease) bool {
	if s.RequestUID != old.RequestUID || s.ClusterUID == "" || s.InfrastructureUID == "" || !declarationDigest.MatchString(s.Declaration) {
		return false
	}
	return old.ClusterUID == "" || old.ClusterUID == s.ClusterUID && old.InfrastructureUID == s.InfrastructureUID && old.Declaration == s.Declaration
}

func (m Manager) absent(ctx context.Context, key client.ObjectKey) bool {
	return apierrors.IsNotFound(m.Reader.Get(ctx, key, &capi.Cluster{})) && apierrors.IsNotFound(m.Reader.Get(ctx, key, &infra.ZStackCluster{}))
}

const deliveryPrefix = "infrastructure.cluster.x-k8s.io/delivery-"

func (m Manager) matches(ctx context.Context, key client.ObjectKey, l Lease) bool {
	var cluster capi.Cluster
	var z infra.ZStackCluster
	if m.Reader.Get(ctx, key, &cluster) != nil || m.Reader.Get(ctx, key, &z) != nil || cluster.UID != l.ClusterUID || z.UID != l.InfrastructureUID ||
		cluster.DeletionTimestamp != nil || z.DeletionTimestamp != nil {
		return false
	}
	ref := cluster.Spec.InfrastructureRef
	ep := cluster.Spec.ControlPlaneEndpoint
	if ref.Name != key.Name || ref.Kind != "ZStackCluster" || ref.APIGroup != infra.SchemeGroupVersion.Group || ep.Host != l.Host || ep.Port != l.Port {
		return false
	}
	for _, k := range []string{"request", "principal"} {
		value := cluster.Annotations[deliveryPrefix+k]
		if value == "" || value != z.Annotations[deliveryPrefix+k] {
			return false
		}
	}
	return cluster.Annotations[deliveryPrefix+"request"] == l.Declaration && z.Annotations[deliveryPrefix+"cluster"] == string(cluster.UID) && z.Spec.EndpointPolicy == infra.EndpointExternal &&
		string(z.Spec.Platform) == string(l.Platform) && z.Spec.ConnectionSecret == l.ConnectionSecret && z.Spec.Project == l.Project && z.Spec.NetworkID == l.NetworkID
}

// Retiring reads the original protected identity after cancellation, even on
// revocation. Never use this path to approve new publishers.
func (m Manager) Retiring(ctx context.Context, ref approval.Target) (Lease, error) {
	var result Lease
	err := m.transact(ctx, func(holds map[types.UID]Lease) (bool, error) {
		old, ok := holds[ref.UID]
		if !ok {
			return false, ErrOwner
		}
		if _, err := m.live(ctx, ref, old, true); err != nil {
			return false, err
		}
		result = old
		return false, nil
	})
	return result, err
}

// Release removes only our hold, after deletion and a fresh writer fence.
// It never updates the borrowed reservation, provider inventory or frontend.
func (m Manager) Release(ctx context.Context, ref approval.Target) error {
	return m.transact(ctx, func(holds map[types.UID]Lease) (bool, error) {
		old, ok := holds[ref.UID]
		obj, err := m.live(ctx, ref, old, true)
		if err != nil {
			return false, err
		}
		// Even an empty cancellation must conflict with a concurrent first reserve.
		if !ok {
			return true, nil
		}
		stock := map[string]Observation{}
		if m.read(ctx, ProviderName, &stock) == nil {
			return false, ErrEvidence
		}
		o := stock[old.Host]
		if !o.fresh(old.Frontend) || o.ReservationRevision != old.ReservationRevision || !o.ObservedAt.After(old.BoundAt) || !o.PublishersAbsent || o.Publisher != (Binding{}) || o.Fenced != old.Binding ||
			!o.ObservedAt.After(obj.DeletionTimestamp.Time) {
			return false, ErrEvidence
		}
		if !m.absent(ctx, ref.Key) {
			return false, ErrOwner
		}
		delete(holds, ref.UID)
		return true, nil
	})
}

// HoldFor reads the complete protected ledger for the external listener.
// A free address is distinguishable from missing, conflicting or corrupt data.
func (m Manager) HoldFor(ctx context.Context, uid types.UID, f Frontend) (Lease, error) {
	var b ledger
	cm := m.read(ctx, LedgerName, &b)
	if cm == nil || cm.UID != uid || !b.valid() || !f.valid() {
		return Lease{}, ErrLedger
	}
	for _, l := range b.Holds {
		if conflicts(l.Frontend, f) {
			if l.Frontend != f {
				return Lease{}, ErrOwner
			}
			return l, nil
		}
	}
	return Lease{}, nil
}
