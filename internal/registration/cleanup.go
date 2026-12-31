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

package registration

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/types"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	strict "sigs.k8s.io/json"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/zstack"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/zsvirt"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

// CheckManagerMachine requires the protected external collector for v2.
// Read-only status clients never need access to the collection volume.
func (s Store) CheckManagerMachine(ctx context.Context, owner *clusterv1.Cluster, infra *infrav1.ZStackCluster, m *clusterv1.Machine, obj *infrav1.ZStackMachine) (context.Context, error) {
	scoped, err := s.CheckMachine(ctx, owner, infra, m, obj)
	if err != nil {
		return nil, err
	}
	if !scoped.Value(claimKey{}).(grant).legacy() {
		root, err := s.openCollector()
		if err != nil {
			return nil, err
		}
		_ = root.Close()
	}
	return scoped, nil
}

func (s Store) openCollector() (*os.Root, error) {
	if !filepath.IsAbs(s.CleanupDir) {
		return nil, identity.ErrAccessDenied
	}
	root, err := os.OpenRoot(s.CleanupDir)
	if err != nil {
		return nil, identity.ErrAccessDenied
	}
	return root, nil
}

// The two files have independent publishers. Neither contains bootstrap
// payloads or hashes. The collector must not let guests write either file.
const consumed = "Consumed"

type reference struct {
	Delivery                 vm.Delivery `json:"delivery"`
	MachineInfrastructureUID types.UID   `json:"machineInfrastructureUID"`
	Account                  string      `json:"accountUUID"`
	TagUUID                  string      `json:"tagUUID"`
	Access                   string      `json:"access"`
	Method                   string      `json:"cleanupMethod"`
}

type approval struct {
	Assurance           CleanupAssurance `json:"assurance,omitzero"`
	Ref                 reference        `json:"ref"`
	ValidUntil          time.Time        `json:"validUntil"`
	NodeUID             types.UID        `json:"nodeUID"`
	FullRead            bool             `json:"fullRead"`
	AllowRemove         bool             `json:"allowRemove"`
	AllowIsolate        bool             `json:"allowIsolate"`
	Cancel              bool             `json:"cancel"`
	MaintenanceApproved bool             `json:"maintenanceApproved"`
}

type observation struct {
	Assurance          CleanupAssurance `json:"assurance,omitzero"`
	AuditID            string           `json:"auditID,omitempty"`
	PlatformChannel    string           `json:"platformChannel,omitempty"`
	Ref                reference        `json:"ref"`
	ObservedAt         time.Time        `json:"observedAt"`
	ValidUntil         time.Time        `json:"validUntil"`
	NodeUID            types.UID        `json:"nodeUID"`
	Outcome            string           `json:"outcome"`
	OriginalChannel    string           `json:"originalChannel"`
	Protected          bool             `json:"protected"`
	IsolationAccepted  bool             `json:"isolationAccepted"`
	Isolated           bool             `json:"isolated"`
	DeliveryStopped    bool             `json:"deliveryStopped"`
	CredentialsInvalid bool             `json:"credentialsInvalid"`
	StopStartVerified  bool             `json:"stopStartVerified"`
}

type proof struct {
	Grant approval
	Guest observation
}

// CleanupFiles shares the v2 reader's exact wire format with the automatic
// publisher. The authorization source and the collector remain independent.
type CleanupFiles = proof
type CleanupReference = reference

// CleanupAssurance is present in both files to reject mixed generations.
type CleanupAssurance struct {
	Mode         string `json:"mode"`
	BootID       string `json:"bootID"`
	Revision     string `json:"revision"`
	CollectionID string `json:"collectionID"`
}

type liveCleanup struct{}
type ConfirmCleanup func(context.Context, CleanupFiles) bool

// WithCleanupCheck requires the live management-side fence for this loan.
// A mounted pair alone cannot prove it survived revocation or a new boot.
func WithCleanupCheck(ctx context.Context, confirm ConfirmCleanup) context.Context {
	return context.WithValue(ctx, liveCleanup{}, confirm)
}

func (p proof) checked(ctx context.Context) bool {
	a, o := p.Grant, p.Guest
	confirm, required := ctx.Value(liveCleanup{}).(ConfirmCleanup)
	if a.Assurance == (CleanupAssurance{}) && o.Assurance == (CleanupAssurance{}) && o.AuditID == "" && o.PlatformChannel == "" {
		return !required
	}
	return confirm != nil && p.paired() && confirm(ctx, p)
}

func (p proof) paired() bool {
	a, o := p.Grant, p.Guest
	x := a.Assurance
	return x == o.Assurance && wire.ValidBoot(x.BootID) && strings.TrimSpace(x.Revision) != "" &&
		(x.Mode == "RegisteredNode" || x.Mode == "PinnedNode" || x.Mode == "HostWitness") &&
		uuid.MatchString(x.CollectionID) && uuid.MatchString(o.AuditID) && a.NodeUID != "" &&
		(o.PlatformChannel == wire.Present || o.PlatformChannel == wire.Absent)
}

func decode(root *os.Root, path string, out any) bool {
	f, err := root.Open(path)
	if err != nil {
		return false
	}
	raw, err := readProtected(f)
	if err != nil {
		return false
	}
	violations, err := strict.UnmarshalStrict(raw, out)
	return err == nil && len(violations) == 0
}

func (s Store) proof(ctx context.Context, d vm.Delivery) (proof, error) {
	p, err := s.mounted(ctx, d)
	if err != nil {
		return proof{}, err
	}
	if !p.checked(ctx) || !time.Now().Before(p.Guest.ValidUntil) {
		return proof{}, identity.ErrAccessDenied
	}
	return p, nil
}

// mounted only screens local inputs. It cannot authorize a platform action.
func (s Store) mounted(ctx context.Context, d vm.Delivery) (proof, error) {
	g, err := s.current(ctx)
	m, ok := ctx.Value(machineKey{}).(machineClaim)
	b := d.Create.Binding
	if err != nil || g.legacy() || !ok || b.Scope != g.scope() || b.ClusterUID != g.ClusterUID ||
		b.MachineUID != string(m.Target.MachineUID) || !uuid.MatchString(b.VMUUID) || d.NetworkID != g.NetworkID || d.ImageID != g.ImageID ||
		d.Create.Check(b.Scope, c.Create) != c.NoFailure || !d.Version.Valid() {
		return proof{}, identity.ErrAccessDenied
	}
	root, err := s.openCollector()
	if err != nil {
		return proof{}, err
	}
	defer func() { _ = root.Close() }()
	var p proof
	if !decode(root, b.VMUUID+".grant.json", &p.Grant) || !decode(root, b.VMUUID+".guest.json", &p.Guest) ||
		!p.valid(g, m, d, time.Now()) {
		return proof{}, identity.ErrAccessDenied
	}
	return p, nil
}

type cleanupTurnKey struct{}

type cleanupAdmission func(context.Context, func(context.Context) (string, error)) (string, error)

type cleanupTurn struct {
	store Store
	enter cleanupAdmission
}

// WithCleanupTurn is only used after BindCleanup requires a live verifier.
func (s Store) WithCleanupTurn(ctx context.Context, enter cleanupAdmission) context.Context {
	if confirm, _ := ctx.Value(liveCleanup{}).(ConfirmCleanup); confirm == nil {
		return ctx
	}
	return context.WithValue(ctx, cleanupTurnKey{}, cleanupTurn{s, enter})
}

var ErrCleanupBusy = errors.New("CleanupTurnBusy")

// RunRetirement takes the same site turn as RunCleanup before any tenant
// session is acquired. It supplies no grant: the controller rechecks the
// handoff or resumes a prior claim read-only within this turn.
func RunRetirement(ctx context.Context, work func(context.Context) error) error {
	turn, managed := ctx.Value(cleanupTurnKey{}).(cleanupTurn)
	if !managed {
		return work(ctx)
	}
	if turn.enter == nil || ctx.Err() != nil {
		return ErrCleanupBusy
	}
	entered := false
	_, err := turn.enter(ctx, func(owned context.Context) (string, error) {
		if entered || owned.Err() != nil {
			return "", ErrCleanupBusy
		}
		entered = true
		return "", work(owned)
	})
	if !entered && err == nil {
		return ErrCleanupBusy
	}
	return err
}

// RunCleanup keeps inspection and revocation in one admission. No pair is
// cached: the channel must reopen and confirm live evidence on every check.
func RunCleanup(ctx context.Context, uid, node types.UID, record vm.CreateRecord, work func(context.Context) string) (reason, deferredAudit string) {
	turn, managed := ctx.Value(cleanupTurnKey{}).(cleanupTurn)
	if !managed {
		return work(ctx), ""
	}
	if turn.enter == nil || ctx.Err() != nil || uid == "" || record.State != vm.Claimed {
		return vm.CleanupUnverified, ""
	}
	d := vm.Delivery{
		Create: record.Intent.Operation, Version: record.Delivery,
		ImageID: record.Parameters.ImageID, NetworkID: record.Parameters.NetworkID,
	}
	p, err := turn.store.mounted(ctx, d)
	if err != nil || !p.paired() || p.Grant.Cancel || p.Grant.Ref.MachineInfrastructureUID != uid || p.Grant.NodeUID != node {
		return vm.CleanupUnverified, ""
	}
	entered := false
	reason, err = turn.enter(ctx, func(owned context.Context) (string, error) {
		entered = true
		return work(owned), nil
	})
	if err == ErrCleanupBusy && !entered && ctx.Err() == nil {
		// A scheduled retry is not a new verification. Only identify the
		// previously observed audit when both files are still live and unchanged.
		if latest, e := turn.store.mounted(ctx, d); e == nil && latest == p && ctx.Err() == nil {
			return vm.CleanupUnverified, p.Guest.AuditID
		}
	}
	if err != nil {
		return vm.CleanupUnverified, ""
	}
	return reason, ""
}

func (p proof) valid(g grant, m machineClaim, d vm.Delivery, now time.Time) bool {
	a, o := p.Grant, p.Guest
	ref := reference{Delivery: d, MachineInfrastructureUID: m.Target.InfrastructureUID, Account: g.AccountUUID, TagUUID: a.Ref.TagUUID, Access: g.Evidence.Access, Method: g.Evidence.CleanupMethod}
	if a.Ref != ref || o.Ref != ref || ref.MachineInfrastructureUID == "" || !uuid.MatchString(ref.TagUUID) ||
		!a.FullRead || !o.Protected || a.Cancel != m.Cancel || !now.Before(a.ValidUntil) || a.ValidUntil.After(g.ValidUntil) ||
		o.NodeUID != a.NodeUID || o.ObservedAt.After(now) || !now.Before(o.ValidUntil) ||
		o.ValidUntil.Sub(o.ObservedAt) > 2*time.Minute || o.ValidUntil.After(a.ValidUntil) {
		return false
	}
	if o.OriginalChannel == wire.Absent && ref.Method == cleanupStopStart && (!a.MaintenanceApproved || !o.StopStartVerified) {
		return false
	}
	return true
}

func (p proof) Read(_ context.Context, d vm.Delivery) (vm.CleanupEvidence, error) {
	var none vm.CleanupEvidence
	o := p.Guest
	if o.Ref.Delivery != d {
		return none, identity.ErrAccessDenied
	}
	e := vm.CleanupEvidence{Delivery: d, Protected: o.Protected, NodeUID: o.NodeUID, DeliveryStopped: o.DeliveryStopped,
		Isolated: o.Isolated, CredentialsInvalid: o.CredentialsInvalid,
		AwaitingStopStart: p.Grant.Ref == o.Ref && o.Ref.Method == cleanupStopStart && p.Grant.MaintenanceApproved &&
			!p.Grant.Cancel && !o.StopStartVerified && o.PlatformChannel == wire.Absent && o.OriginalChannel == wire.Present}
	switch o.OriginalChannel {
	case wire.Present:
		e.Guest = vm.CopyReadable
	case wire.Absent:
		e.Guest = vm.CopyUnreadable
	default:
		return none, identity.ErrAccessDenied
	}
	switch o.Outcome {
	case consumed:
		if o.NodeUID == "" {
			return none, identity.ErrAccessDenied
		}
		e.Outcome = vm.BootstrapConsumed
	case wire.Pending:
		e.Outcome = vm.BootstrapPending
	case "Failed":
		e.Outcome = vm.BootstrapFailed
	case "Expired":
		e.Outcome = vm.BootstrapCredentialExpired
	default:
		return none, identity.ErrAccessDenied
	}
	return e, nil
}

// The protected agent watches cancellation and terminal bootstrap failures.
// Its acknowledgement is not completion. Only observed fencing, delivery
// stop and invalidation can release the retirement gate.
func (p proof) Isolate(_ context.Context, d vm.Delivery) error {
	if p.Guest.Ref.Delivery != d || !p.Guest.IsolationAccepted {
		return identity.ErrAccessDenied
	}
	return nil
}

type channel struct {
	store Store
	pool  *identity.Pool
}

// CleanupFor returns nil only for an explicitly verified legacy grant.
// A missing or expired v2 authorization must never skip cancellation.
func (s Store) CleanupFor(pool *identity.Pool) func(context.Context) vm.CleanupChannel {
	return func(ctx context.Context) vm.CleanupChannel {
		g, err := s.current(ctx)
		if err == nil && g.legacy() {
			return nil
		}
		return channel{s, pool}
	}
}

// The managed node pin and deletion state may have changed while reading
// the platform. Never authorize a different Node UID from a newly issued file.
func (ch channel) currentMachine(ctx context.Context, m machineClaim, p proof) bool {
	var obj infrav1.ZStackMachine
	if ch.store.Reader.Get(ctx, m.Target.Key, &obj) != nil || obj.UID != m.Target.InfrastructureUID ||
		(obj.DeletionTimestamp != nil) != m.Cancel {
		return false
	}
	pin := types.UID(obj.Annotations[infrav1.NodeUIDAnnotation])
	if pin != "" && pin != p.Grant.NodeUID {
		return false
	}
	return m.Cancel || p.Guest.Outcome != consumed || pin != ""
}

func (ch channel) open(ctx context.Context, d vm.Delivery) (vm.CleanupChannel, error) {
	// Pin the mounted pair without issuing a live authorization here. Both
	// adapters invoke Resolve before reading the guest or platform and again
	// after the platform read, before applying any action. Each invocation
	// independently verifies the live authority and the same mounted pair.
	p, err := ch.store.mounted(ctx, d)
	if err != nil {
		return nil, err
	}
	controls := zstack.CleanupControls{Guest: p, Resolve: func(ctx context.Context, current vm.Delivery) (zstack.CleanupGrant, error) {
		latest, err := ch.store.proof(ctx, current)
		if err != nil || latest != p || current != d {
			return zstack.CleanupGrant{}, identity.ErrAccessDenied
		}
		m := ctx.Value(machineKey{}).(machineClaim)
		bindings := identity.BindingStore{Reader: ch.store.Reader, Authorize: ch.store.Authorize}
		op, err := bindings.Read(ctx, m.Target)
		if err != nil || op != d.Create || !ch.currentMachine(ctx, m, latest) || !time.Now().Before(latest.Guest.ValidUntil) {
			return zstack.CleanupGrant{}, identity.ErrAccessDenied
		}
		a := latest.Grant
		return zstack.CleanupGrant{Delivery: d, Account: a.Ref.Account, TagUUID: a.Ref.TagUUID, Access: a.Ref.Access,
			ConnectionSecret: ctx.Value(claimKey{}).(grant).Credential, NodeUID: a.NodeUID, ValidUntil: latest.Guest.ValidUntil,
			FullRead: a.FullRead, AllowRemove: a.AllowRemove, AllowIsolate: a.AllowIsolate, Cancel: a.Cancel}, nil
	}}
	var adapter vm.CleanupChannel
	switch d.Create.Binding.Scope.Platform {
	case c.Cloud:
		adapter = zstack.NewCleanup(ch.pool, controls)
	case c.ZSvirt:
		adapter = zsvirt.NewCleanup(ch.pool, controls)
	default:
		return nil, identity.ErrAccessDenied
	}
	if p.Guest.PlatformChannel == "" {
		return adapter, nil
	}
	return observedChannel{CleanupChannel: adapter, platform: p.Guest.PlatformChannel}, nil
}

// Never join an earlier guest observation with a changed platform readback.
// Removal acknowledgements (including lost ones) require a fresh observation.
type observedChannel struct {
	vm.CleanupChannel
	platform string
}

func (ch observedChannel) Inspect(ctx context.Context, d vm.Delivery) (vm.CleanupEvidence, error) {
	e, err := ch.CleanupChannel.Inspect(ctx, d)
	matches := ch.platform == wire.Present && e.Platform == vm.CopyReadable || ch.platform == wire.Absent && e.Platform == vm.CopyUnreadable
	if err != nil || !matches {
		return vm.CleanupEvidence{}, identity.ErrAccessDenied
	}
	return e, nil
}

func (ch observedChannel) Revoke(ctx context.Context, d vm.Delivery) error {
	if ch.platform != wire.Present {
		return identity.ErrAccessDenied
	}
	return ch.CleanupChannel.Revoke(ctx, d)
}

func (ch channel) Inspect(ctx context.Context, d vm.Delivery) (vm.CleanupEvidence, error) {
	adapter, err := ch.open(ctx, d)
	if err != nil {
		return vm.CleanupEvidence{}, err
	}
	return adapter.Inspect(ctx, d)
}

func (ch channel) Revoke(ctx context.Context, d vm.Delivery) error {
	adapter, err := ch.open(ctx, d)
	if err != nil {
		return err
	}
	return adapter.Revoke(ctx, d)
}

func (ch channel) Isolate(ctx context.Context, d vm.Delivery) error {
	adapter, err := ch.open(ctx, d)
	if err != nil {
		return err
	}
	return adapter.Isolate(ctx, d)
}

// BindCleanup attaches an additional live authorization check for managed
// machines only. The legacy collector retains its original trust boundary.
func (s Store) BindCleanup(ctx context.Context, confirm ConfirmCleanup) (context.Context, error) {
	g, err := s.current(ctx)
	if err != nil {
		return nil, err
	}
	if g.Evidence.LogScope != CAPZLogs {
		return ctx, nil
	}
	if confirm == nil {
		return nil, identity.ErrAccessDenied
	}
	return WithCleanupCheck(ctx, confirm), nil
}
