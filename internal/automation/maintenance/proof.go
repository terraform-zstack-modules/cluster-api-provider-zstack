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

package maintenance

import (
	"context"
	"time"

	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	strict "sigs.k8s.io/json"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/cleanup"
	gw "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	nv "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/nodeverify"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/controller"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

// Permit is independently resolved on every pass, including while a lone
// control plane is down. Recovery reads never imply permission to start.
type Permit struct {
	Window
	ValidUntil                                                      time.Time
	AllowStopStart, LoadProtected, OriginalVerified, SessionsClosed bool
}

// Receipt is a fresh protected read of the original power job. A running=false
// bit alone could mean a transition instead of a stopped guest.
type Receipt struct {
	Target                                          gw.Target
	ObservedAt                                      time.Time
	Completed, SessionRevoked, InterruptionObserved bool
	PowerState, TaskID                              string
}

// Recovery binds the live Node and business probe to this boot, and the
// cleanup controller's audit to the exact observation it accepted.
type Recovery struct {
	Window
	Current                         nv.Target
	ObservedAt, ProbeValidUntil     time.Time
	ControllerAudit                 string
	CredentialsRevoked, ProbePassed bool
	AuditWithdrawn                  bool
}

func (op operation) permit(ctx context.Context, w Window, write bool) bool {
	p, err := op.Resolve(ctx, w.Machine)
	return err == nil && p.canonical() == w.canonical() && p.allows(ctx, write)
}

func (p Permit) allows(ctx context.Context, write bool) bool {
	now := time.Now()
	w := p.Window
	return ctx.Err() == nil && p.OriginalVerified && p.SessionsClosed &&
		now.Before(p.ValidUntil) && (!write || p.AllowStopStart && p.LoadProtected && !now.Before(w.Opens) && now.Before(w.Closes))
}

func (op operation) read(ctx context.Context, j Record, action gw.Action) (Receipt, error) {
	target := j.target(action)
	read := target
	read.Action, read.ReadOf = gw.ReadOriginal, action
	since := time.Now()
	out, err := op.execute(ctx, gw.Command{Target: read})
	if err != nil || out.Outcome != c.Completed || out.Instance == nil || out.Instance.Binding != target.Create.Binding ||
		!out.Instance.Protected || out.Instance.State != c.Present || out.Instance.Running != (action == gw.StartVM) {
		return Receipt{}, ErrUnknown
	}
	rec, err := op.Receipt(ctx, target)
	want, job := "Stopped", j.StopTask
	if action == gw.StartVM {
		want, job = "Running", j.StartTask
	}
	if err != nil || rec.Target != target || job != "" && rec.TaskID != job || rec.TaskID != "" && !compact.MatchString(rec.TaskID) || !rec.Completed || !rec.SessionRevoked || rec.PowerState != want ||
		rec.ObservedAt.Before(since) || rec.ObservedAt.After(time.Now()) || j.SingleControlPlane && action == gw.StopVM && !rec.InterruptionObserved {
		return Receipt{}, ErrUnknown
	}
	return rec, nil
}

func (r Reconciler) files(ctx context.Context, t nv.Target, previous string) (reg.CleanupFiles, error) {
	var pair reg.CleanupFiles
	var secret core.Secret
	p := r.Publisher
	if p.API == nil || p.API.Get(ctx, client.ObjectKey{Namespace: p.Namespace, Name: cleanup.SecretName}, &secret) != nil || secret.UID != p.SecretUID {
		return pair, ErrEvidence
	}
	vmID := t.Subject.Delivery.Create.Binding.VMUUID
	for key, dst := range map[string]any{".grant.json": &pair.Grant, ".guest.json": &pair.Guest} {
		if unknown, err := strict.UnmarshalStrict(secret.Data[vmID+key], dst); err != nil || len(unknown) != 0 {
			return reg.CleanupFiles{}, ErrEvidence
		}
	}
	// Pin the previous boot on the very policy used to verify this pair.
	// Each subsequent Check still resolves its own live authorization.
	if resolve := p.Resolve; previous != "" && resolve != nil {
		p.Resolve = func(ctx context.Context, target nv.Target) (cleanup.Policy, error) {
			policy, err := resolve(ctx, target)
			if err != nil || policy.PreviousBootID != previous {
				return cleanup.Policy{}, ErrEvidence
			}
			return policy, nil
		}
	}
	if !p.Check(t)(ctx, pair) {
		return reg.CleanupFiles{}, ErrEvidence
	}
	return pair, nil
}

func validPair(t nv.Target, p reg.CleanupFiles, after bool) bool {
	return matchesPair(t, p, after, wire.Absent)
}

func waitingRemoval(t nv.Target, p reg.CleanupFiles) bool {
	return p.Grant.FullRead && p.Grant.AllowRemove && time.Now().Before(p.Grant.ValidUntil) &&
		matchesPair(t, p, false, wire.Present)
}

func matchesPair(t nv.Target, p reg.CleanupFiles, after bool, platform string) bool {
	a, g := p.Grant, p.Guest
	want := wire.Present
	if after {
		want = wire.Absent
	}
	return !a.Cancel && a.MaintenanceApproved && a.Ref.Method == "StopStart" && a.Ref.Delivery == t.Subject.Delivery &&
		a.NodeUID == t.Subject.NodeUID && a.Assurance.BootID == t.Subject.BootID && g.Protected && g.Ref == a.Ref && g.Assurance == a.Assurance &&
		g.NodeUID == a.NodeUID && g.Outcome == wire.Consumed && g.PlatformChannel == platform && g.OriginalChannel == want &&
		compact.MatchString(g.AuditID) && g.StopStartVerified == after && (!after || g.CredentialsInvalid) && !g.ObservedAt.After(time.Now()) && time.Now().Before(g.ValidUntil)
}

func (r Reconciler) signed(ctx context.Context, t nv.Target, audit string) bool {
	var z infra.ZStackMachine
	if r.API.Get(ctx, t.Infrastructure, &z) != nil || z.UID != t.Subject.MachineInfrastructureUID || z.DeletionTimestamp != nil ||
		z.Annotations[infra.NodeUIDAnnotation] != string(t.Subject.NodeUID) {
		return false
	}
	cond := meta.FindStatusCondition(z.Status.Conditions, "BootstrapCleanupComplete")
	digest := controller.CleanupReceipt(z.UID, t.Subject.NodeUID, audit)
	return digest != "" && cond != nil && cond.Message == digest && cond.ObservedGeneration == z.Generation && cond.Status == metav1.ConditionTrue && cond.Reason == vm.CleanupConfirmed
}

// MatchesRecovery requires the same node and delivery on a new boot.
// Once recorded, the new boot is pinned across delayed controller reports.
func (j Record) MatchesRecovery(t nv.Target) bool {
	boot := t.Subject.BootID
	t.Subject.BootID = j.Original.Subject.BootID
	return (j.Phase == Checking || j.Phase == Complete) && t == j.Original && wire.ValidBoot(boot) && boot != t.Subject.BootID && (j.NewBootID == "" || j.NewBootID == boot)
}

func (op operation) recovered(ctx context.Context, j Record) (Recovery, error) {
	since := time.Now()
	live, err := op.Recovery(ctx, j)
	if err != nil || live.canonical() != j.Window || live.ObservedAt.Before(since) || live.ObservedAt.After(time.Now()) ||
		!j.MatchesRecovery(live.Current) || !live.CredentialsRevoked {
		return Recovery{}, ErrEvidence
	}
	return live, nil
}
