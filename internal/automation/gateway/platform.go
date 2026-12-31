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

package gateway

import (
	"context"
	"errors"
	"time"

	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	strict "sigs.k8s.io/json"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/zstack"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/zsvirt"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

// Platform is fixed by the site operator. The API client has only named
// Secret and ConfigMap reads in a protected, non-tenant namespace.
type Platform struct {
	EvidenceUID       types.UID `json:"EvidenceUID,omitempty"`
	CatalogOnly       bool
	API               client.Reader `json:"-"`
	Site              Site
	PolicyName        string
	PolicyUID         types.UID
	Access            identity.GatewayAccess
	Catalog           cloud.CatalogQuery
	MaxBootstrapBytes int
	ProtectedBindings bool
}

// Resolve re-reads an independent protected projection. Only the site's
// authorization controller can publish permits. Duplicate matches fail closed.
func (p Platform) Resolve(ctx context.Context, t Target) (Permit, error) {
	v, err := p.projection(ctx, t)
	if err != nil || !p.secrets(ctx) || ctx.Value(beforeDispatch{}) == true && !p.allowRead(ctx, v) {
		return Permit{}, ErrDenied
	}
	return v, nil
}

// CallerApproval is for the non-secret projection reader only. The server
// independently resolves its own policy and the current Secret revisions.
func (p Platform) CallerApproval(ctx context.Context, t Target) (Authorization, error) {
	v, err := p.projection(ctx, t)
	return v.Authorization, err
}

// ReadPermits loads a strictly parsed, UID-pinned non-secret projection.
// Callers must independently check the site and exact action before use.
func ReadPermits(ctx context.Context, api client.Reader, key client.ObjectKey, uid types.UID) ([]Permit, error) {
	var obj core.ConfigMap
	if api == nil || key.Name == "" || key.Namespace == "" || uid == "" || api.Get(ctx, key, &obj) != nil || obj.UID != uid || obj.DeletionTimestamp != nil {
		return nil, ErrDenied
	}
	var items []Permit
	if bad, err := strict.UnmarshalStrict([]byte(obj.Data["permits.json"]), &items); err != nil || len(bad) > 0 {
		return nil, ErrDenied
	}
	return items, nil
}

func (p Platform) projection(ctx context.Context, t Target) (Permit, error) {
	if p.CatalogOnly && t.Action != ResolveCatalog {
		return Permit{}, ErrDenied
	}
	reg := p.Access.Registration
	ns := reg.Credential.Namespace
	if !p.Site.valid() || reg.Scope != p.Site.Scope || ns == p.Site.Scope.Namespace {
		return Permit{}, ErrDenied
	}
	items, err := ReadPermits(ctx, p.API, client.ObjectKey{Namespace: ns, Name: p.PolicyName}, p.PolicyUID)
	if err != nil {
		return Permit{}, ErrDenied
	}
	var match Permit
	for _, v := range items {
		if v.Target != t {
			continue
		}
		if match != (Permit{}) || v.Site != p.Site || v.Binding.CredentialResourceVersion != p.Access.CredentialVersion || v.NetworkID != p.Catalog.NetworkID || v.ImageID != p.Catalog.ImageID || !v.valid(p.Site, t, time.Now()) {
			return Permit{}, ErrDenied
		}
		match = v
	}
	if match == (Permit{}) {
		return Permit{}, ErrDenied
	}
	return match, nil
}

func (p Platform) secrets(ctx context.Context) bool {
	a := p.Access
	reg := a.Registration
	if !reg.ValidTrust() {
		return false
	}
	matches := func(k client.ObjectKey, uid types.UID, version string) bool {
		var item core.Secret
		return uid != "" && version != "" && p.API.Get(ctx, k, &item) == nil &&
			item.UID == uid && item.ResourceVersion == version && item.DeletionTimestamp == nil
	}
	if !matches(reg.Credential, a.CredentialUID, a.CredentialVersion) {
		return false
	}
	if reg.AllowInsecureHTTP {
		return a.CAUID == "" && a.CAVersion == ""
	}
	return matches(reg.CA, a.CAUID, a.CAVersion)
}

func (p Platform) open(t Target, current func() bool) identity.Open {
	claim := func(ctx context.Context, op c.Operation) c.Decision {
		if t.Action == RetireVM && op == retirement(t) && ctx.Err() == nil && current() {
			return c.Allowed
		}
		return c.Denied
	}
	apis := registration.GatewayAPIs(p.Site.Scope.Platform)
	if t.Action == StartVM || t.Action == StopVM {
		method := "org.zstack.header.vm.APIStartVmInstanceMsg"
		if t.Action == StopVM {
			method = "org.zstack.header.vm.APIStopVmInstanceMsg"
		}
		apis[c.OperationRead] = append(apis[c.OperationRead], method)
	}
	if p.Site.Scope.Platform == c.Cloud {
		return zstack.NewGatewayOpen(func(context.Context, c.Scope, string, string) zstack.Profile {
			return zstack.Profile{Scope: p.Site.Scope, PrincipalUUID: p.Site.PrincipalUUID, NetworkID: p.Catalog.NetworkID, AccountUUID: p.Site.AccountUUID, APIs: apis, MaxBootstrapBytes: p.MaxBootstrapBytes, ProtectedBindings: p.ProtectedBindings}
		}, zstack.Retirement{Claim: claim})
	}
	return zsvirt.NewGatewayOpen(func(context.Context, c.Scope, string, string) zsvirt.Profile {
		return zsvirt.Profile{Scope: p.Site.Scope, NetworkID: p.Catalog.NetworkID, AccountUUID: p.Site.AccountUUID, APIs: apis, MaxBootstrapBytes: p.MaxBootstrapBytes, ProtectedBindings: p.ProtectedBindings}
	}, zsvirt.Retirement{Claim: claim})
}

// Forward authenticates only the fixed project principal. No platform session
// credential, SDK response body or arbitrary caller URL crosses the gateway.
func (p Platform) Forward(ctx context.Context, permit Permit, q Command, current func() bool) (Result, error) {
	if !current() || p.Site != permit.Site || permit.Target != q.Target || permit.PayloadSHA256 != q.Digest() || p.Catalog.Scope != p.Site.Scope || p.Catalog.AccountUUID != p.Site.AccountUUID ||
		p.Site.Scope.Platform == c.Cloud && p.Catalog.UserUUID != p.Site.PrincipalUUID {
		return Result{}, ErrDenied
	}
	var result Result
	var recorded issued
	var err error
	if q.Target.Action == ResolveCatalog {
		open := zstack.OpenCatalog()
		if p.Site.Scope.Platform == c.ZSvirt {
			open = zsvirt.OpenCatalog()
		}
		err = identity.CatalogAccess(p.Access).Verify(ctx, p.API, identity.GatewayCatalog(open), p.Catalog)
		result = Result{Outcome: c.Completed, CatalogSHA256: CatalogDigest(p.Catalog)}
	} else {
		err = p.Access.WithOperation(ctx, p.API, p.open(q.Target, current), permit.NetworkID, func(api c.Compute) error {
			if q.Target.Action == CreateVM {
				reader, ok := api.(cloud.CatalogReader)
				if !ok || reader.VerifyCatalog(ctx, p.Catalog) != c.NoFailure {
					return ErrDenied
				}
			}
			if p.EvidenceUID != "" && q.Target.Action == CreateVM {
				pending := Result{Outcome: c.Unknown}
				if q.Target.Create.Binding.Scope.Platform == c.ZSvirt {
					pending.TaskID = q.Target.Create.ID
				}
				recorded = p.recordIssuance(ctx, api, permit, q, pending)
				recorded.staging = true
				if recorded.digest == ([32]byte{}) || permit.MachineInfrastructureUID == "" || p.remember(ctx, permit, pending, recorded) != nil {
					return ErrDenied
				}
				recorded.staging = false
			}
			if !current() {
				return ErrDenied
			}
			result, err = perform(ctx, api, permit, q, current)
			if p.EvidenceUID != "" && (q.Target.Action == CreateVM || q.Target.ReadOf == CreateVM) && err == nil && current() {
				recorded = p.recordIssuance(ctx, api, permit, q, result)
			}
			return err
		})
	}
	// A dropped login result can leave an upstream session without a known ID.
	if errors.Is(err, identity.ErrRevocationPending) || errors.Is(err, identity.ErrLoginFailed) {
		return Result{}, ErrRevocation
	}
	if err != nil {
		return Result{}, ErrUncertain
	}
	if p.remember(ctx, permit, result, recorded) != nil {
		return Result{}, ErrUncertain
	}
	return result, nil
}

func retirement(t Target) c.Operation {
	return c.Operation{Action: c.Retire, Binding: t.Create.Binding, ID: t.OperationID}
}

func receipt(r c.Receipt) (Result, error) {
	if r.TaskID() != "" && !valid(compact, r.TaskID()) {
		return Result{}, ErrUncertain
	}
	return Result{Outcome: r.Outcome(), Reason: r.Reason(), TaskID: r.TaskID()}, nil
}

type backend interface {
	GatewayPowerRead(context.Context, c.Binding, bool) ([]c.Instance, bool, c.Reason)
	GatewayTag(context.Context, vm.Delivery, string, bool, func() bool) (vm.CopyState, error)
	GatewayJob(context.Context, c.Operation, string) c.Receipt
	GatewayPower(context.Context, c.Binding, bool, string) c.Receipt
}

func perform(ctx context.Context, api c.Compute, p Permit, q Command, current func() bool) (Result, error) {
	t := q.Target
	b := t.Create.Binding
	switch t.Action {
	case CreateVM:
		req := *q.Create
		req.Bootstrap = c.NewBootstrap(q.Bootstrap)
		return settle(ctx, api, req.Operation, api.CreateVM(ctx, req), current)
	case RetireVM:
		recycler, ok := api.(c.Recycler)
		if !ok {
			return Result{}, ErrDenied
		}
		info, r := recycler.InspectRetirement(ctx, b)
		if r != c.NoFailure || info.Binding != b || info.RootVolumeUUID != t.RootUUID || info.ImageID != p.ImageID || info.State != c.Present || !current() {
			return Result{}, ErrDenied
		}
		op := retirement(t)
		return settle(ctx, api, op, recycler.RetireVM(ctx, op), current)
	case ReadOriginal:
		if t.ReadOf == ResolveMember {
			return readMember(ctx, api, p, q, current)
		}
		if t.ReadOf == RetireVM && t.TaskID == "" {
			return readRecycle(ctx, api, p, t, current)
		}
		if t.TaskID != "" {
			switch t.ReadOf {
			case CreateVM:
				return receipt(api.QueryTask(ctx, t.Create, t.TaskID))
			case RetireVM:
				return receipt(api.QueryTask(ctx, retirement(t), t.TaskID))
			default:
				return Result{}, ErrDenied
			}
		}
	}
	return observeOrMaintain(ctx, api, p, t, current)
}

func readPower(ctx context.Context, svc backend, b c.Binding, start bool, current func() bool) (Result, error) {
	rows, pending, reason := svc.GatewayPowerRead(ctx, b, start)
	if reason != c.NoFailure || !current() {
		return Result{}, ErrUncertain
	}
	if pending && len(rows) == 0 {
		return Result{PowerPending: true}, nil
	}
	if pending || len(rows) != 1 || rows[0].Binding != b || !rows[0].Protected || rows[0].State != c.Present {
		return Result{}, ErrUncertain
	}
	return Result{Outcome: c.Completed, Instance: &rows[0]}, nil
}

func observeOrMaintain(ctx context.Context, api c.Compute, p Permit, t Target, current func() bool) (Result, error) {
	b := t.Create.Binding
	svc, ok := api.(backend)
	if !ok {
		return Result{}, ErrDenied
	}
	if t.Action == RemoveTag || t.ReadOf == RemoveTag {
		d := vm.Delivery{Create: t.Create, ImageID: p.ImageID, NetworkID: p.NetworkID}
		state, err := svc.GatewayTag(ctx, d, t.TagUUID, t.Action == RemoveTag, current)
		if err != nil {
			return Result{}, ErrUncertain
		}
		if t.Action == RemoveTag {
			return Result{Outcome: c.Unknown, Reason: c.NotFound}, nil
		}
		if state == vm.CopyUnknown {
			return Result{}, ErrUncertain
		}
		return Result{Outcome: c.Completed, PlatformCopy: state}, nil
	}
	if t.Action == ReadOriginal && power(t) {
		return readPower(ctx, svc, b, t.ReadOf == StartVM, current)
	}
	rows, reason := api.LookupVM(ctx, b)
	// A negative inventory may only inform the original create probe.
	// Neither a failed lookup nor an empty read is evidence of retirement.
	if t.Action == ReadOriginal && t.ReadOf == CreateVM && t.TaskID == "" && reason == c.NotFound && len(rows) == 0 && current() {
		return Result{Outcome: c.Unknown, Reason: c.NotFound}, nil
	}
	if reason != c.NoFailure || len(rows) != 1 || rows[0].Binding != b || !rows[0].Protected {
		return Result{}, ErrUncertain
	}
	if t.Action == ReadOriginal {
		return Result{Outcome: c.Completed, Instance: &rows[0]}, nil
	}
	start := t.Action == StartVM
	if (!start && t.Action != StopVM) || rows[0].State != c.Present || rows[0].Running == start || !current() {
		return Result{}, ErrDenied
	}
	return settle(ctx, api, c.Operation{Binding: b, ID: t.OperationID}, svc.GatewayPower(ctx, b, start, t.OperationID), current)
}

// Both platforms may return a job before checking the initiating session. Do not
// revoke it immediately after acceptance. Only observe that very job on the
// original SDK loan. Never turn ambiguous evidence into a rejection or retry.
func settle(ctx context.Context, api c.Compute, op c.Operation, submitted c.Receipt, current func() bool) (Result, error) {
	if submitted.Outcome() != c.Accepted {
		return receipt(submitted)
	}
	id := submitted.TaskID()
	if !valid(compact, id) {
		return Result{}, ErrUncertain
	}
	budget := 5 * time.Second
	if op.Binding.Scope.Platform == c.Cloud && op.Action == c.Create {
		// Some Cloud creates finish just past five seconds. Keep the original
		// session long enough to capture the task result before logout.
		budget = 8 * time.Second
	}
	bounded, stop := context.WithTimeout(ctx, budget)
	defer stop()
	// The final tick and the timeout can become runnable together. A live
	// policy read may also consume the remainder of the observation window.
	deadline, _ := bounded.Deadline()
	active := func() bool { return bounded.Err() == nil && time.Now().Before(deadline) }
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-bounded.Done():
			return receipt(submitted)
		case <-tick.C:
			if !active() || !current() || !active() {
				return receipt(submitted)
			}
			var r c.Receipt
			if op.Binding.Scope.Platform == c.ZSvirt && (op.Action == c.Create || op.Action == c.Retire) {
				r = api.QueryTask(bounded, op, id)
			} else if svc, ok := api.(backend); ok {
				r = svc.GatewayJob(bounded, op, id)
			} else {
				return Result{}, ErrUncertain
			}
			if r.TaskID() != id || r.Outcome() == c.Rejected {
				return receipt(c.Unconfirmed(id, nil))
			}
			if r.Outcome() != c.Accepted {
				return receipt(r)
			}
		}
	}
}

// readRecycle is a separate permit, including when the original write was
// interrupted. Only the adapter can verify ownership and disk disposition.
func readRecycle(ctx context.Context, api c.Compute, p Permit, t Target, current func() bool) (Result, error) {
	recycler, ok := api.(c.Recycler)
	if !ok || p.Target != t || !current() {
		return Result{}, ErrDenied
	}
	v, reason := recycler.InspectRetirement(ctx, t.Create.Binding)
	r := Result{Outcome: c.Completed, Recycle: &v}
	if reason != c.NoFailure || v.ImageID != p.ImageID || !r.recycleMatches(t) || !current() || ctx.Err() != nil {
		return Result{}, ErrUncertain
	}
	return r, nil
}

type memberReader interface {
	Network(context.Context, network.Key) (cloud.EndpointNetwork, c.Reason)
	ResolveMember(context.Context, network.Key, c.Operation, c.Receipt) (cloud.Member, c.Reason)
	VerifyMember(context.Context, network.Key, cloud.Member, bool) c.Reason
}

func readMember(ctx context.Context, api c.Compute, p Permit, q Command, current func() bool) (Result, error) {
	svc, ok := api.(memberReader)
	if !ok || p.Target != q.Target || q.Member == nil || q.Member.Outcome != c.Completed || p.PayloadSHA256 != q.Digest() || !current() {
		return Result{}, ErrDenied
	}
	op := q.Target.Create
	b := op.Binding
	k := network.Key{Scope: b.Scope, ClusterUID: b.ClusterUID, NetworkID: p.NetworkID}
	m := q.Member.Old
	if m == (cloud.Member{}) {
		var reason c.Reason
		m, reason = svc.ResolveMember(ctx, k, op, c.NewReceipt(q.Member.Outcome, q.Target.TaskID, c.NoFailure))
		if reason != c.NoFailure {
			return Result{}, ErrUncertain
		}
	} else if m.Binding != b || svc.VerifyMember(ctx, k, m, false) != c.NoFailure {
		return Result{}, ErrDenied
	}
	n, reason := svc.Network(ctx, k)
	if reason != c.NoFailure || m.Binding != b || !n.SupportsMember(k, m) || !current() || ctx.Err() != nil {
		return Result{}, ErrUncertain
	}
	return Result{Outcome: c.Completed, Inventory: &Inventory{Member: m, Network: n}}, nil
}
