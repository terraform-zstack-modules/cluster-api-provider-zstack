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

package site

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"time"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/util/wait"
	"sigs.k8s.io/controller-runtime/pkg/client"
	strict "sigs.k8s.io/json"

	u "github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/unattended"
)

// Collector runs under the independent station account. Its source root
// holds readbacks from the site, never writable by the tenant. The private
// vault is authoritative; the public checkpoint is just its projection.
type Collector struct {
	Command
	Source, Vault, Launcher, LauncherDigest string
	RehearsalIdentity, RehearsalPolicy      string
}

type observer struct {
	station
	source, vault *os.Root
}

var attemptID = regexp.MustCompile("^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$")

func encodeFile(dir *os.Root, name string, value any) error {
	b, err := json.Marshal(value)
	if err != nil {
		return u.ErrEvidence
	}
	return publish(dir, name, b)
}

func retain(dir *os.Root, name string, b []byte) error {
	if _, err := dir.Lstat(name); errors.Is(err, os.ErrNotExist) {
		return publish(dir, name, b)
	}
	existing, err := read(dir, name)
	if err != nil || !bytes.Equal(b, existing) {
		return u.ErrEvidence
	}
	return nil
}

func (o observer) save(raw []byte) error {
	pin := u.Digest(raw)[7:]
	if retain(o.vault, pin, raw) != nil {
		return u.ErrEvidence
	}
	return retain(o.exchange, pin+".origin", raw)
}

func (o observer) copyOrigin(pin string) error {
	if !digest.MatchString(pin) {
		return u.ErrEvidence
	}
	b, err := read(o.source, pin[7:])
	if err != nil || u.Digest(b) != pin {
		return u.ErrEvidence
	}
	return o.save(b)
}

// Collect the original seven independent streams byte-for-byte. Their
// identity, interval, cursors and event ordering must already be present.
// Never manufacture positions, timestamps or missing observations.
func (o observer) streams(p u.Plan, cp u.Checkpoint, row *u.Attempt, actual *observationRun) error {
	if row.Sources != nil {
		return u.ErrEvidence
	}
	for _, pin := range []string{row.Clock.Snapshot, row.Recovery.Audit, row.Recovery.RetainedBefore, row.Recovery.RetainedAfter} {
		if pin != "" && o.copyOrigin(pin) != nil {
			return u.ErrEvidence
		}
	}
	for _, name := range sources {
		key := row.ID + "." + name + ".json"
		if _, err := o.source.Lstat(key); errors.Is(err, os.ErrNotExist) && row.Outcome != passed && row.Failure == missingAudit {
			continue
		}
		b, err := read(o.source, key)
		if err != nil {
			return u.ErrEvidence
		}
		var c u.Capture
		if unknown, err := strict.UnmarshalStrict(b, &c); err != nil || len(unknown) > 0 || c.OriginDigest != "" || c.Summary != "" ||
			c.Plan != cp.Plan || c.Platform != p.Platform || c.SiteUID != p.SiteUID || c.AttemptUID != row.ID || c.Kind != row.Kind || c.Source != name {
			return u.ErrEvidence
		}
		if row.Outcome == passed {
			if actual == nil {
				return u.ErrEvidence
			}
			b, err = actual.verifySource(p, *row, c, b)
			if err != nil {
				return err
			}
		}
		if o.save(b) != nil {
			return u.ErrEvidence
		}
		c.OriginDigest = u.Digest(b)
		c.Summary = u.SummaryDigest(*row)
		raw, err := json.Marshal(c)
		if err != nil || publish(o.exchange, key, raw) != nil {
			return u.ErrEvidence
		}
		row.Sources = append(row.Sources, u.Digest(raw))
	}
	return nil
}

func (o observer) claim(ctx context.Context, p u.Checkpoint) (booking, error) {
	var b booking
	var trusted u.Checkpoint
	if receive(ctx, o.vault, "checkpoint.json", &trusted) != nil || trusted != p || receive(ctx, o.exchange, reservation(p), &b) != nil || b.Previous != p || !attemptID.MatchString(b.ID) {
		return booking{}, ErrUnconfirmed
	}
	if encodeFile(o.vault, reservation(p), b) != nil {
		return booking{}, ErrUnconfirmed
	}
	return b, nil
}

func (o observer) ack(ctx context.Context, old u.Checkpoint, l u.Ledger, row u.Attempt) (u.Checkpoint, error) {
	next, err := l.Append(old, row)
	if err != nil {
		return old, u.ErrLedger
	}
	var proposal, authority u.Checkpoint
	if receive(ctx, o.exchange, row.ID+".proposal.json", &proposal) != nil || proposal != next {
		return old, ErrUnconfirmed
	}
	run, err := o.Read(ctx)
	if err != nil || run.Checkpoint != old {
		return old, ErrUnconfirmed
	}
	raw, err := json.Marshal(l)
	if err != nil || !bytes.Equal(raw, run.Ledger) {
		return old, u.ErrLedger
	}
	run.Checkpoint = next
	if _, err := u.Verify(run, l.Plan.Platform); err != nil && !errors.Is(err, u.ErrIncomplete) {
		return old, err
	}
	if receive(ctx, o.vault, "checkpoint.json", &authority) != nil || authority != old {
		return old, ErrUnconfirmed
	}
	// An immutable successor slot ensures two observers cannot advance the
	// same checkpoint, including after a crash between the two projections.
	slot := fmt.Sprintf("accepted-%03d.json", next.Count)
	if publish(o.vault, slot, raw) != nil {
		return old, ErrUnconfirmed
	}
	for _, root := range []*os.Root{o.vault, o.exchange} {
		if encodeFile(root, "next.json", next) != nil || root.Rename("next.json", "checkpoint.json") != nil {
			return old, ErrUnconfirmed
		}
		d, err := root.Open(".")
		if err != nil {
			return old, ErrUnconfirmed
		}
		err = d.Sync()
		if d.Close() != nil || err != nil {
			return old, ErrUnconfirmed
		}
	}
	return next, nil
}

func (c Collector) launch(ctx context.Context, b booking) error {
	if !(Command{Reader: c.Launcher, ReaderDigest: c.LauncherDigest}).readerOK() {
		return ErrObservation
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, c.Launcher, c.Platform, c.Source, c.Exchange)
	cmd.Stdin = bytes.NewReader(raw)
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	if cmd.Run() != nil {
		return ErrUnconfirmed
	}
	return nil
}

type finish struct {
	Last      Milestone
	Completed bool
}

type observationRun struct {
	observer
	boot           Boot
	binding        Binding
	api            client.WithWatch
	target         ProbeTarget
	actions        map[string]ActionReceipt
	probeJournal   string
	maintenanceKey client.ObjectKey
	maintenanceUID string
	cleanup        receiptWatch
	probes         []workloadSample
}

func (r *observationRun) stage(ctx context.Context, index int) (bool, error) {
	var last finish
	name := fmt.Sprintf("%s.%d.%t", r.boot.Attempt, min(index+1, 3), index == 3)
	var m Milestone
	if _, err := r.exchange.Lstat(name + ".requested.json"); errors.Is(err, os.ErrNotExist) {
		if _, err := r.exchange.Lstat(r.boot.Attempt + ".finished.json"); err == nil {
			if receive(ctx, r.exchange, r.boot.Attempt+".finished.json", &last) != nil || last.Completed {
				return false, u.ErrEvidence
			}
			return true, nil
		}
		return false, nil
	}
	if receive(ctx, r.exchange, name+".requested.json", &m) != nil || m.Key != r.boot.Key || m.Request == "" || m.Cluster == "" || m.Infrastructure == "" ||
		m.Deleted != (index == 3) || m.Workers != []int32{2, 3, 1, 1}[index] || m.Generation != int64(min(index+1, 3)) {
		return false, u.ErrEvidence
	}
	var proof Observation
	if receive(ctx, r.source, name+".observed.json", &proof) != nil || proof.Attempt != r.boot.Attempt || proof.Actual != m || r.copyOrigin(proof.Origin) != nil {
		return false, u.ErrEvidence
	}
	current, err := readBinding(ctx, r.api, r.boot)
	if err != nil || current != r.binding || !matchesRequest(ctx, r.api, r.boot, m) {
		return false, u.ErrEvidence
	}
	if !m.Deleted {
		if r.readProbe(ctx, proof) != nil {
			return false, ErrObservation
		}
		if err := r.maintenance(ctx, m); err != nil {
			// Keep only a completed stage. Polling rechecks both workload
			// and management evidence, never reuses the old probe result.
			r.probes = r.probes[:len(r.probes)-1]
			if errors.Is(err, errReceiptPending) {
				return false, nil
			}
			return false, ErrObservation
		}
	}
	if index == 0 {
		r.target = ProbeTarget{AttemptUID: r.boot.Attempt, Server: proof.Server, CASHA256: proof.CASHA256}
	}
	return true, encodeFile(r.exchange, name+".observed.json", proof)
}

func matchesRequest(ctx context.Context, api client.Reader, b Boot, m Milestone) bool {
	var obj infra.ZStackClusterRequest
	err := api.Get(ctx, b.Key, &obj)
	if m.Deleted {
		return apierrors.IsNotFound(err)
	}
	spec := b.Spec
	spec.WorkerReplicas = m.Workers
	return err == nil && obj.UID == m.Request && obj.Generation == m.Generation && obj.Spec == spec && obj.DeletionTimestamp == nil &&
		obj.Status.ClusterUID == m.Cluster && obj.Status.InfrastructureUID == m.Infrastructure && ready(&obj, m)
}

func (r *observationRun) complete(ctx context.Context, previous u.Checkpoint, l u.Ledger, t trace) (u.Checkpoint, error) {
	var end finish
	var row u.Attempt
	id := r.boot.Attempt
	if receive(ctx, r.exchange, id+".finished.json", &end) != nil || receive(ctx, r.source, id+".attempt.json", &row) != nil ||
		row.ID != id || row.Kind != normalKind || row.Outcome == passed && !end.Completed ||
		end.Last.Request != "" && string(end.Last.Request) != row.RequestUID {
		return previous, u.ErrEvidence
	}
	if r.streams(l.Plan, previous, &row, r) != nil {
		return previous, u.ErrEvidence
	}
	if row.Outcome == passed {
		if !end.Last.Deleted || r.outage(ctx, row, t) != nil {
			return previous, u.ErrEvidence
		}
	}
	summary := row
	summary.Sources = nil
	if encodeFile(r.exchange, id+".attempt.json", summary) != nil {
		return previous, ErrUnconfirmed
	}
	return r.ack(ctx, previous, l, row)
}

func (r *observationRun) outage(ctx context.Context, row u.Attempt, t trace) error {
	if len(row.Members) == 0 || row.Members[0].VMUUID != t.Target.VMUUID {
		return u.ErrEvidence
	}
	r.target.VMUUID = row.Members[0].VMUUID
	if r.target != t.Target {
		return u.ErrEvidence
	}
	var dispatch struct {
		AttemptUID, VMUUID string
		StopRequestedAt    time.Time
	}
	if receive(ctx, r.source, row.ID+".stop.json", &dispatch) != nil || dispatch.AttemptUID != row.ID || dispatch.VMUUID != r.target.VMUUID {
		return u.ErrEvidence
	}
	t.StopRequestedAt = dispatch.StopRequestedAt
	out, err := t.outage(dispatch.StopRequestedAt)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(t)
	if err != nil || r.save(raw) != nil {
		return u.ErrEvidence
	}
	var e evidence
	// The driver has not published the capture archive yet. Read only the
	// independent station's sealed byte copies, keyed by the actual digest.
	copies := map[string][]byte{}
	for _, name := range sources {
		b, err := read(r.exchange, row.ID+"."+name+".json")
		if err != nil {
			return u.ErrEvidence
		}
		copies[u.Digest(b)] = b
	}
	e.run.Archive = func(pin string) ([]byte, error) { return copies[pin], nil }
	if !e.outage(row, out, out.Up.Sub(out.Down).Nanoseconds()) {
		return u.ErrEvidence
	}
	return encodeFile(r.vault, row.ID+".outage.json", out)
}

func (r *observationRun) observe(ctx context.Context, claim booking, l u.Ledger) (u.Checkpoint, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	watchDone, err := r.watch(ctx, cancel)
	if err != nil {
		return claim.Previous, err
	}
	done := make(chan trace, 1)
	go func() {
		t, err := probe(ctx, r.source, claim.ID)
		if err != nil {
			done <- trace{}
			return
		}
		done <- t
	}()
	if encodeFile(r.exchange, claim.ID+".boot.json", r.boot) != nil {
		return claim.Previous, ErrUnconfirmed
	}
	for i := range 4 {
		if err := wait.PollUntilContextCancel(ctx, 250*time.Millisecond, true, func(ctx context.Context) (bool, error) { return r.stage(ctx, i) }); err != nil {
			return claim.Previous, err
		}
		if _, err := r.exchange.Lstat(claim.ID + ".finished.json"); err == nil {
			break
		}
	}
	var result finish
	if receive(ctx, r.exchange, claim.ID+".finished.json", &result) != nil {
		return claim.Previous, ErrUnconfirmed
	}
	var t trace
	if result.Completed {
		select {
		case err := <-watchDone:
			if err != nil {
				return claim.Previous, err
			}
		case <-ctx.Done():
			return claim.Previous, ErrObservation
		}
		select {
		case t = <-done:
		case <-ctx.Done():
			return claim.Previous, ErrObservation
		}
	}
	return r.complete(ctx, claim.Previous, l, t)
}

func (c Collector) next(ctx context.Context, o observer, p u.Checkpoint, l u.Ledger) (u.Checkpoint, error) {
	b, err := o.claim(ctx, p)
	if err != nil {
		return p, err
	}
	check := l
	if _, err := check.Append(p, u.Attempt{ID: b.ID}); err != nil {
		return p, err
	}
	seen := map[string]bool{c.RehearsalIdentity: true, c.RehearsalPolicy: true}
	for _, row := range l.Entries {
		var old Binding
		if row.Attempt.ID == b.ID || receive(ctx, o.vault, row.Attempt.ID+".binding.json", &old) != nil || !old.validFor(l.Plan, row.Attempt, seen) {
			return p, u.ErrEvidence
		}
	}
	if c.launch(ctx, b) != nil {
		return p, ErrUnconfirmed
	}
	var boot Boot
	if receive(ctx, o.source, b.ID+".boot.json", &boot) != nil || boot.Attempt != b.ID || boot.Plan != p.Plan || o.copyOrigin(boot.Origin) != nil {
		return p, u.ErrEvidence
	}
	api, err := observerClient(ctx, o.source, boot)
	if err != nil {
		return p, ErrObservation
	}
	bind, err := readBinding(ctx, api, boot)
	if err != nil || !bind.valid(l.Plan, b.ID, seen) || o.save(bind.raw()) != nil || encodeFile(o.vault, b.ID+".binding.json", bind) != nil {
		return p, u.ErrEvidence
	}
	run := observationRun{observer: o, boot: boot, binding: bind, api: api}
	return run.observe(ctx, b, l)
}

func (c Collector) Run(ctx context.Context) (u.Report, error) {
	deadline, ok := ctx.Deadline()
	if !ok || !attemptID.MatchString(c.RehearsalIdentity) || !attemptID.MatchString(c.RehearsalPolicy) || c.RehearsalIdentity == c.RehearsalPolicy ||
		(c.Platform != cloudPlatform && c.Platform != virtPlatform) || !(Command{Reader: c.Launcher, ReaderDigest: c.LauncherDigest}).readerOK() {
		return u.Report{}, ErrObservation
	}
	var roots []*os.Root
	defer func() {
		for _, root := range roots {
			_ = root.Close()
		}
	}()
	for _, path := range []string{c.Archive, c.Exchange, c.Source, c.Vault} {
		root, err := openPrivate(path)
		if err != nil {
			return u.Report{}, err
		}
		roots = append(roots, root)
		info, err := root.Stat(".")
		if err != nil {
			return u.Report{}, u.ErrEvidence
		}
		for _, other := range roots[:len(roots)-1] {
			a, err := other.Stat(".")
			if err != nil || os.SameFile(a, info) {
				return u.Report{}, u.ErrEvidence
			}
		}
	}
	o := observer{station{roots[0], roots[1]}, roots[2], roots[3]}
	p := c.Previous
	for ctx.Err() == nil {
		run, err := o.Read(ctx)
		if err != nil || run.Checkpoint != p {
			return u.Report{}, u.ErrLedger
		}
		var l u.Ledger
		if bad, err := strict.UnmarshalStrict(run.Ledger, &l); err != nil || len(bad) > 0 || l.Checkpoint() != p || l.Plan.Candidate != c.Candidate || l.Plan.Platform != c.Platform ||
			time.Now().Before(l.Plan.From) || deadline.After(l.Plan.Until) {
			return u.Report{}, u.ErrLedger
		}
		if p.Count > 0 {
			report, err := u.Verify(run, c.Platform)
			if !errors.Is(err, u.ErrIncomplete) {
				return report, err
			}
			if p.Count > c.Previous.Count && l.Entries[p.Count-1].Attempt.Outcome != passed {
				return u.Report{}, ErrAttempt
			}
		}
		p, err = c.next(ctx, o, p, l)
		if err != nil {
			return u.Report{}, err
		}
	}
	return u.Report{}, ctx.Err()
}
