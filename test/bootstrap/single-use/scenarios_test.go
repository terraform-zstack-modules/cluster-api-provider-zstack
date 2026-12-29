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

package singleuse

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

type fixture struct {
	authority
	key   tls.Certificate
	ref   string
	x     exchange
	state readings
}

func setup(t *testing.T, platform c.Platform) fixture {
	t.Helper()
	a := newAuthority(t)
	now := time.Now()
	key := a.issue(t, x509.ExtKeyUsageClientAuth, now.Add(time.Hour))
	ref := randomText()
	scope := c.Scope{Platform: platform, Namespace: "tenant-a", ConnectionID: "site-a", Project: "project-a"}
	b := c.Binding{Scope: scope, ClusterUID: "cluster-a", MachineUID: "machine-a", VMUUID: strings.Repeat("1", 32)}
	d := vm.Delivery{Create: c.Operation{Binding: b, ID: strings.Repeat("2", 32), Action: c.Create},
		ImageID: strings.Repeat("3", 32), NetworkID: strings.Repeat("4", 32),
		Version: vm.DeliveryVersion{SecretUID: "input-uid", ResourceVersion: "1", Channel: vm.UserData}}
	target := subject{original: d, requestUID: "request-a", infraUID: "infra-a", account: strings.Repeat("5", 32)}
	completed := c.NewReceipt(c.Completed, "synthetic", c.NoFailure)
	grant := grant{target: target, receipt: completed,
		locator: sha256.Sum256([]byte(ref)), peer: pin(key), revision: "first",
		start: now.Add(-time.Second), end: now.Add(time.Minute)}
	state := readings{completed: target, receipt: completed,
		scope: scope, account: target.account,
		instances: []c.Instance{{Binding: b, Running: true, Protected: true, State: c.Present}},
		assigned:  target, cert: grant.peer, revision: grant.revision, until: grant.end}
	x := exchange{grant: grant, read: func() readings { return state }, dir: t.TempDir(),
		marker: []byte(randomText()), audit: log.New(io.Discard, "", 0)}
	return fixture{a, key, ref, x, state}
}

// Do not surface response or transport text in a failing assertion.
func redeem(client *http.Client, url, body string, expected []byte) int {
	res, err := client.Post(url, "application/octet-stream", strings.NewReader(body))
	if err != nil {
		return 0
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, 1024))
	closed := res.Body.Close()
	if err != nil || closed != nil || res.Header.Get("Cache-Control") != "no-store" {
		return -1
	}
	switch res.StatusCode {
	case http.StatusForbidden:
		if len(data) == 0 {
			return http.StatusForbidden
		}
	case http.StatusOK:
		if bytes.Equal(data, expected) {
			return http.StatusOK
		}
	}
	return -1
}

func expect(t *testing.T, want, got int) {
	t.Helper()
	if want != got {
		t.Fatalf("expected result %d, got %d", want, got)
	}
}

func TestReference(t *testing.T) {
	for _, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
		t.Run(string(platform), func(t *testing.T) {
			t.Run("first-identity", func(t *testing.T) { identity(t, setup(t, platform)) })
			t.Run("copyable-key-counterexample", func(t *testing.T) { copiedKey(t, setup(t, platform)) })
			t.Run("concurrent-consumption", func(t *testing.T) { concurrent(t, setup(t, platform)) })
			t.Run("rotation", func(t *testing.T) { rotate(t, setup(t, platform)) })
			t.Run("disconnect", func(t *testing.T) { disconnect(t, setup(t, platform)) })
			t.Run("audit-and-cache", func(t *testing.T) { residue(t, setup(t, platform)) })
			t.Run("binding", func(t *testing.T) { reject(t, setup(t, platform)) })
		})
	}
}

func identity(t *testing.T, f fixture) {
	url := f.serve(t, f.x)
	other := f.issue(t, x509.ExtKeyUsageClientAuth, time.Now().Add(time.Hour))
	expired := f.issue(t, x509.ExtKeyUsageClientAuth, time.Now().Add(-time.Minute))
	rogue := newAuthority(t)
	for _, caller := range []*http.Client{f.client(), f.client(expired), rogue.client(f.key),
		f.client(rogue.issue(t, x509.ExtKeyUsageClientAuth, time.Now().Add(time.Hour)))} {
		expect(t, 0, redeem(caller, url, f.ref, f.x.marker))
	}
	// A valid certificate for another VM and a copied locator are insufficient.
	expect(t, 403, redeem(f.client(other), url, f.ref, f.x.marker))
	owner := f.client(f.key)
	expect(t, 403, redeem(owner, url, randomText(), f.x.marker))
	expect(t, 403, redeem(owner, url, f.ref+";machine=machine-a", f.x.marker))
	expect(t, 403, redeem(owner, url+"?vm=original", f.ref, f.x.marker))
	expect(t, 200, redeem(owner, url, f.ref, f.x.marker))
}

func copiedKey(t *testing.T, f fixture) {
	// A clone with both the exact client key and the locator wins the race.
	// This expected failure of attribution is a reason to reject deployment.
	url := f.serve(t, f.x)
	clone := f.client(f.key)
	expect(t, 200, redeem(clone, url, f.ref, f.x.marker))
	expect(t, 403, redeem(f.client(f.key), url, f.ref, f.x.marker))
}

func concurrent(t *testing.T, f fixture) {
	urls := [2]string{f.serve(t, f.x), f.serve(t, f.x)}
	client := f.client(f.key)
	const count = 16
	results := make(chan int, count)
	barrier := make(chan struct{})
	var wg sync.WaitGroup
	for i := range count {
		wg.Go(func() { <-barrier; results <- redeem(client, urls[i%2], f.ref, f.x.marker) })
	}
	close(barrier)
	wg.Wait()
	close(results)
	totals := map[int]int{}
	for code := range results {
		totals[code]++
	}
	expect(t, 1, totals[200])
	expect(t, count-1, totals[403])
	// Recreate the service with no memory of successful sends.
	expect(t, 403, redeem(client, f.serve(t, f.x), f.ref, f.x.marker))
	other := setup(t, f.state.scope.Platform)
	other.x.dir = f.x.dir
	second := &other.x.grant.target
	second.original.Create.Binding.VMUUID = strings.Repeat("6", 32)
	second.original.Create.Binding.MachineUID = "machine-b"
	second.original.Create.ID = strings.Repeat("7", 32)
	second.original.Version.SecretUID = "second-input"
	second.infraUID = "infra-b"
	next := other.state
	next.completed = *second
	next.receipt = c.NewReceipt(c.Completed, "second-task", c.NoFailure)
	other.x.grant.receipt = next.receipt
	next.assigned = next.completed
	next.instances[0].Binding = next.completed.original.Create.Binding
	other.x.read = func() readings { return next }
	expect(t, 200, redeem(other.client(other.key), other.serve(t, other.x), other.ref, other.x.marker))
}

func rotate(t *testing.T, f fixture) {
	fresh := f.issue(t, x509.ExtKeyUsageClientAuth, time.Now().Add(time.Hour))
	next := f.state
	next.revision = "second"
	next.cert = pin(fresh)
	old := f.x
	old.read = func() readings { return next }
	expect(t, 403, redeem(f.client(f.key), f.serve(t, old), f.ref, f.x.marker))
	rotated := old
	ref := randomText()
	rotated.grant.locator = sha256.Sum256([]byte(ref))
	rotated.grant.peer = next.cert
	rotated.grant.revision = next.revision
	url := f.serve(t, rotated)
	expect(t, 403, redeem(f.client(f.key), url, ref, f.x.marker))
	expect(t, 403, redeem(f.client(fresh), url, f.ref, f.x.marker))
	expect(t, 200, redeem(f.client(fresh), url, ref, f.x.marker))
	// Even a fresh reference for the same VM cannot reopen a spent claim.
	third := randomText()
	rotated.grant.locator = sha256.Sum256([]byte(third))
	expect(t, 403, redeem(f.client(fresh), f.serve(t, rotated), third, f.x.marker))
}

func disconnect(t *testing.T, f fixture) {
	client := f.client(f.key)
	missing := f.x
	missing.dir = filepath.Join(f.x.dir, "absent")
	expect(t, 403, redeem(client, f.serve(t, missing), f.ref, f.x.marker))
	dropped := f.x
	dropped.afterClaim = func() { panic(http.ErrAbortHandler) }
	expect(t, 0, redeem(client, f.serve(t, dropped), f.ref, f.x.marker))
	expect(t, 403, redeem(client, f.serve(t, f.x), f.ref, f.x.marker))
	// Revocation between durable claim and response also burns the slot.
	var revoked atomic.Bool
	x := f.x
	x.dir = t.TempDir()
	x.afterClaim = func() { revoked.Store(true) }
	x.read = func() readings {
		if revoked.Load() {
			return readings{}
		}
		return f.state
	}
	expect(t, 403, redeem(client, f.serve(t, x), f.ref, x.marker))
	x.afterClaim = nil
	revoked.Store(false)
	expect(t, 403, redeem(client, f.serve(t, x), f.ref, x.marker))
}

func residue(t *testing.T, f fixture) {
	var audit bytes.Buffer
	f.x.audit = log.New(&audit, "", 0)
	url := f.serve(t, f.x)
	res, err := f.client(f.key).Post(url, "application/octet-stream", strings.NewReader(f.ref))
	must(t, err)
	raw, err := io.ReadAll(res.Body)
	must(t, res.Body.Close())
	must(t, err)
	if res.StatusCode != 200 || !bytes.Equal(raw, f.x.marker) || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("missing synthetic marker or cache directive")
	}
	cache := filepath.Join(t.TempDir(), "synthetic-cache")
	must(t, os.WriteFile(cache, raw, 0600))
	expect(t, 403, redeem(f.client(f.key), url, f.ref, raw))
	if audit.String() != "claimed\ndenied\n" {
		t.Fatal("unexpected audit fields")
	}
	files, err := os.ReadDir(f.x.dir)
	must(t, err)
	expect(t, 1, len(files))
	disk, err := os.ReadFile(filepath.Join(f.x.dir, files[0].Name()))
	must(t, err)
	expect(t, 0, len(disk))
	for _, needle := range []string{f.ref, string(raw)} {
		if strings.Contains(files[0].Name()+audit.String(), needle) {
			t.Fatal("unexpected retained material")
		}
	}
	cached, err := os.ReadFile(cache)
	must(t, err)
	if !bytes.Equal(cached, raw) {
		t.Fatal("failed to demonstrate residual copy")
	}
	must(t, os.Remove(cache))
}

func reject(t *testing.T, f fixture) {
	const replacement = "replacement"
	mutations := map[string]func(*readings){
		"missing-platform":   func(r *readings) { r.instances = nil },
		"ambiguous":          func(r *readings) { r.instances = append(r.instances, r.instances[0]) },
		"unprotected":        func(r *readings) { r.instances[0].Protected = false },
		"stopped":            func(r *readings) { r.instances[0].Running = false },
		"different-vm":       func(r *readings) { r.instances[0].Binding.VMUUID = "foreign" },
		"tenant":             func(r *readings) { r.scope.Namespace = "tenant-b" },
		"account":            func(r *readings) { r.account = "another" },
		"project":            func(r *readings) { r.scope.Project = "project-b" },
		"connection":         func(r *readings) { r.scope.ConnectionID = "site-b" },
		"platform":           func(r *readings) { r.scope.Platform = "unknown" },
		"accepted":           func(r *readings) { r.receipt = c.NewReceipt(c.Accepted, "pending", c.NoFailure) },
		"unknown":            func(r *readings) { r.receipt = c.NewReceipt(c.Unknown, "pending", c.Timeout) },
		"wrong-completion":   func(r *readings) { r.receipt = c.NewReceipt(c.Completed, "wrong-task", c.NoFailure) },
		"old-operation":      func(r *readings) { r.completed.original.Create.ID = "another" },
		"rotated-secret":     func(r *readings) { r.completed.original.Version.ResourceVersion = "2" },
		"same-name":          func(r *readings) { r.completed.requestUID = replacement },
		"different-machine":  func(r *readings) { r.assigned.original.Create.Binding.MachineUID = replacement },
		"different-cluster":  func(r *readings) { r.assigned.original.Create.Binding.ClusterUID = replacement },
		"no-first-identity":  func(r *readings) { r.assigned = subject{} },
		"expired-assignment": func(r *readings) { r.until = time.Now() },
		"revoked":            func(r *readings) { r.revision = "" },
	}
	for name, change := range mutations {
		t.Run(name, func(t *testing.T) {
			state := f.state
			state.instances = append([]c.Instance(nil), state.instances...)
			change(&state)
			x := f.x
			x.read = func() readings { return state }
			expect(t, 403, redeem(f.client(f.key), f.serve(t, x), f.ref, x.marker))
		})
	}
	now := time.Now()
	for _, window := range [][2]time.Time{
		{now.Add(-time.Minute), now}, {now.Add(time.Minute), now.Add(2 * time.Minute)},
		{now.Add(-time.Minute), now.Add(2 * time.Minute)},
	} {
		x := f.x
		x.grant.start, x.grant.end = window[0], window[1]
		expect(t, 403, redeem(f.client(f.key), f.serve(t, x), f.ref, x.marker))
	}
	// All prior attempts must have been rejected before the irreversible claim.
	expect(t, 200, redeem(f.client(f.key), f.serve(t, f.x), f.ref, f.x.marker))
}
