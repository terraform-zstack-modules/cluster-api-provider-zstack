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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/util/wait"
	strict "sigs.k8s.io/json"

	u "github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/unattended"
)

// station stores only redacted summaries in the replay directory. Its second
// root is a private exchange with the independent recorder and supervisor.
// The driver never writes the external checkpoint or the original evidence.
type station struct {
	archive, exchange *os.Root
}

func openPrivate(path string) (*os.Root, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, u.ErrEvidence
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, u.ErrEvidence
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, u.ErrEvidence
	}
	after, err := root.Stat(".")
	if err != nil || !os.SameFile(info, after) {
		_ = root.Close()
		return nil, u.ErrEvidence
	}
	return root, nil
}

// Use a hard link to publish the fully synced file only if no prior writer
// owns the name. A crash cannot turn a reservation into a new opportunity.
func publish(root *os.Root, name string, b []byte) error {
	if len(b) == 0 || len(b) > 16<<20 {
		return u.ErrEvidence
	}
	temp := "." + name + ".pending"
	f, err := root.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return ErrUnconfirmed
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if f.Close() != nil || err != nil || root.Link(temp, name) != nil || root.Remove(temp) != nil {
		return ErrUnconfirmed
	}
	dir, err := root.Open(".")
	if err != nil {
		return ErrUnconfirmed
	}
	defer func() { _ = dir.Close() }()
	if dir.Sync() != nil {
		return ErrUnconfirmed
	}
	return nil
}

func receive(ctx context.Context, root *os.Root, name string, target any) error {
	return wait.PollUntilContextCancel(ctx, time.Second, true, func(context.Context) (bool, error) {
		if _, err := root.Lstat(name); errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		raw, err := read(root, name)
		if err != nil {
			return false, u.ErrEvidence
		}
		if unknown, err := strict.UnmarshalStrict(raw, target); err != nil || len(unknown) > 0 {
			return false, u.ErrEvidence
		}
		return true, nil
	})
}

func (s station) Read(ctx context.Context) (u.Run, error) {
	var run u.Run
	if receive(ctx, s.exchange, "checkpoint.json", &run.Checkpoint) != nil {
		return run, u.ErrLedger
	}
	var err error
	run.Ledger, err = read(s.archive, "ledger.json")
	if err != nil {
		return run, err
	}
	run.Archive = func(pin string) ([]byte, error) {
		if !digest.MatchString(pin) {
			return nil, u.ErrEvidence
		}
		return read(s.archive, pin[7:]+".json")
	}
	return run, nil
}

func reservation(p u.Checkpoint) string { return fmt.Sprintf("reserve-%03d.json", p.Count+1) }

type booking struct {
	Previous u.Checkpoint
	ID       string
}

func (s station) Reserve(ctx context.Context, p u.Checkpoint, id string) error {
	if ctx.Err() != nil {
		return ErrUnconfirmed
	}
	b, err := json.Marshal(booking{p, id})
	if err != nil || publish(s.exchange, reservation(p), b) != nil {
		return ErrUnconfirmed
	}
	return nil
}

func (s station) origin(pin string) error {
	if !digest.MatchString(pin) {
		return u.ErrEvidence
	}
	b, err := read(s.exchange, pin[7:]+".origin")
	defer clear(b)
	if err != nil || u.Digest(b) != pin {
		return u.ErrEvidence
	}
	return nil
}

var sources = []string{"Management", platformSource, "Gateway", "Inventory", "Login", "Workload", "Network"}

func (s station) Capture(ctx context.Context, id string, m Milestone, cause error) (u.Attempt, error) {
	var row u.Attempt
	raw, err := json.Marshal(struct {
		Last      Milestone
		Completed bool
	}{m, cause == nil})
	if err != nil || publish(s.exchange, id+".finished.json", raw) != nil || receive(ctx, s.exchange, id+".attempt.json", &row) != nil || row.ID != id || row.Sources != nil {
		return row, u.ErrEvidence
	}
	for _, pin := range []string{row.Recovery.Audit, row.Recovery.RetainedBefore, row.Recovery.RetainedAfter, row.Clock.Snapshot} {
		if pin != "" && s.origin(pin) != nil {
			return row, u.ErrEvidence
		}
	}
	for _, source := range sources {
		name := id + "." + source + ".json"
		if _, err := s.exchange.Lstat(name); errors.Is(err, os.ErrNotExist) && row.Outcome != passed && row.Failure == missingAudit {
			continue
		}
		b, err := read(s.exchange, name)
		if err != nil {
			return row, u.ErrEvidence
		}
		var cap u.Capture
		bad, err := strict.UnmarshalStrict(b, &cap)
		if err != nil || len(bad) > 0 || cap.AttemptUID != id || cap.Source != source || cap.Summary != u.SummaryDigest(row) || s.origin(cap.OriginDigest) != nil {
			return row, u.ErrEvidence
		}
		pin := u.Digest(b)
		if publish(s.archive, pin[7:]+".json", b) != nil {
			return row, ErrUnconfirmed
		}
		row.Sources = append(row.Sources, pin)
	}
	return row, nil
}

func (s station) Commit(ctx context.Context, p u.Checkpoint, id string, run u.Run) error {
	var current booking
	if receive(ctx, s.exchange, reservation(p), &current) != nil || current != (booking{p, id}) {
		return ErrUnconfirmed
	}
	now, err := s.Read(ctx)
	if err != nil || now.Checkpoint != p {
		return ErrUnconfirmed
	}
	var old u.Ledger
	if bad, err := strict.UnmarshalStrict(now.Ledger, &old); err != nil || len(bad) > 0 || old.Checkpoint() != p {
		return ErrUnconfirmed
	}
	name := strings.TrimPrefix(run.Checkpoint.Head, "sha256:") + ".ledger"
	if publish(s.archive, name, run.Ledger) != nil || s.archive.Link(name, "next") != nil || s.archive.Rename("next", "ledger.json") != nil {
		return ErrUnconfirmed
	}
	proposed, err := json.Marshal(run.Checkpoint)
	if err != nil || publish(s.exchange, id+".proposal.json", proposed) != nil {
		return ErrUnconfirmed
	}
	return wait.PollUntilContextCancel(ctx, time.Second, true, func(ctx context.Context) (bool, error) {
		now, err := s.Read(ctx)
		if err != nil || now.Checkpoint != p && now.Checkpoint != run.Checkpoint {
			return false, ErrUnconfirmed
		}
		return now.Checkpoint == run.Checkpoint, nil
	})
}
