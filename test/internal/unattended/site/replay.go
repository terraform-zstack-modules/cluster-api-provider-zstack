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
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	strict "sigs.k8s.io/json"

	u "github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/unattended"
)

var digest = regexp.MustCompile("^sha256:[0-9a-f]{64}$")

// Input contains the checkpoint and digest pins held independently of Dir.
type Input struct {
	Dir, Candidate, Special string
	Checkpoint              u.Checkpoint
}
type Result struct {
	Origins []string
	// Retained lists the identical before/after inventory pin for every row, including failures.
	Retained []string
	Plan     u.Plan
	Report   u.Report
	Special  Special
}

type evidence struct {
	origins []string
	root    *os.Root
	ledger  u.Ledger
	run     u.Run
	special Special
}

func (e *evidence) close() {
	if e.root != nil {
		_ = e.root.Close()
	}
}
func (e *evidence) load(input Input, platform string) error {
	dir, candidate, checkpoint := input.Dir, input.Candidate, input.Checkpoint
	if !digest.MatchString(input.Special) || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || !digest.MatchString(candidate) || !digest.MatchString(checkpoint.Plan) || !digest.MatchString(checkpoint.Head) || checkpoint.Count < 3 || checkpoint.Count > 128 {
		return u.ErrLedger
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return u.ErrLedger
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return u.ErrLedger
	}
	e.root = root
	b, err := read(root, "ledger.json")
	if err != nil {
		return u.ErrLedger
	}
	var ledger u.Ledger
	if unknown, err := strict.UnmarshalStrict(b, &ledger); err != nil || len(unknown) != 0 || ledger.Plan.Candidate != candidate || ledger.Plan.Platform != platform {
		return u.ErrLedger
	}
	archive := func(pin string) ([]byte, error) {
		if !digest.MatchString(pin) {
			return nil, u.ErrEvidence
		}
		raw, err := read(root, strings.TrimPrefix(pin, "sha256:")+".json")
		if err != nil || u.Digest(raw) != pin {
			return nil, u.ErrEvidence
		}
		return raw, nil
	}
	e.ledger = ledger
	e.run = u.Run{Ledger: b, Checkpoint: checkpoint, Archive: archive}
	raw, err := read(root, "special.json")
	if err != nil || u.Digest(raw) != input.Special {
		return u.ErrEvidence
	}
	if bad, err := strict.UnmarshalStrict(raw, &e.special); err != nil || len(bad) != 0 {
		return u.ErrEvidence
	}
	return nil
}

func read(root *os.Root, name string) ([]byte, error) {
	const limit = 16 << 20
	before, err := root.Lstat(name)
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm()&0077 != 0 || before.Size() <= 0 || before.Size() > limit {
		return nil, u.ErrEvidence
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, u.ErrEvidence
	}
	defer func() { _ = f.Close() }()
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) || after.Mode() != before.Mode() {
		return nil, u.ErrEvidence
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) != before.Size() {
		return nil, u.ErrEvidence
	}
	return data, nil
}

// Replay returns a plan only with its verified report. Failure never yields
// a partially accepted site.
func Replay(input Input, platform string) (Result, error) {
	var e evidence
	defer e.close()
	if err := e.load(input, platform); err != nil {
		return Result{}, err
	}
	r, err := u.Verify(e.run, platform)
	if err != nil {
		return Result{}, err
	}
	seen := map[string]bool{}
	if !e.reserve(seen) || !e.check(seen) {
		return Result{}, u.ErrEvidence
	}
	return e.result(r), nil
}

// ReplayPair uses the same bytes for plan extraction and the shared replay.
func ReplayPair(cloud, zsvirt Input) ([2]Result, error) {
	var empty [2]Result
	var a, b evidence
	defer a.close()
	defer b.close()
	if err := a.load(cloud, cloudPlatform); err != nil {
		return empty, err
	}
	if err := b.load(zsvirt, virtPlatform); err != nil {
		return empty, err
	}
	reports, err := u.VerifyPair(a.run, b.run)
	if err != nil {
		return empty, err
	}
	seen := map[string]bool{}
	if !a.reserve(seen) || !b.reserve(seen) || !a.check(seen) || !b.check(seen) {
		return empty, u.ErrEvidence
	}
	return [2]Result{a.result(reports[0]), b.result(reports[1])}, nil
}

// RunSite binds one test entry point to independently supplied pins.
func RunSite(platform string) (u.Report, error) {
	if platform != cloudPlatform && platform != virtPlatform {
		return u.Report{}, u.ErrLedger
	}
	prefix := "CAPZ_" + strings.ToUpper(platform) + "_UNATTENDED_"
	count, err := strconv.Atoi(os.Getenv(prefix + "COUNT"))
	if err != nil {
		return u.Report{}, u.ErrLedger
	}
	checkpoint := u.Checkpoint{Plan: os.Getenv(prefix + "PLAN"), Head: os.Getenv(prefix + "HEAD"), Count: count}
	out, err := Replay(Input{os.Getenv(prefix + "DIR"), os.Getenv(prefix + "CANDIDATE"), os.Getenv(prefix + "SPECIAL"), checkpoint}, platform)
	return out.Report, err
}

func (e *evidence) result(r u.Report) Result {
	retained := make([]string, len(e.ledger.Entries))
	for i, row := range e.ledger.Entries {
		retained[i] = row.Attempt.Recovery.RetainedBefore
	}
	return Result{Plan: e.ledger.Plan, Report: r, Special: e.special, Origins: e.origins, Retained: retained}
}
