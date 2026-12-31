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

// Package singleuse is a test-only counterfactual. There is no production
// provisioning path for the independent per-VM client key used here.
package singleuse

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

type digest [sha256.Size]byte

// Created from protected intent, before delivery. The VM never submits this.
type subject struct {
	original                      vm.Delivery
	account, requestUID, infraUID string
}

// The reference embedded in UserData is a locator. Neither the independent
// identity pin nor any bootstrap material appears in the request.
type grant struct {
	target        subject
	receipt       c.Receipt
	locator, peer digest
	revision      string
	start, end    time.Time
}

// Model three independent reads. Completion must be paired with its original
// operation. The client certificate assignment is hypothetical, not a Witness.
type readings struct {
	completed subject
	receipt   c.Receipt
	scope     c.Scope
	account   string
	instances []c.Instance
	assigned  subject
	cert      digest
	revision  string
	until     time.Time
}

func (g grant) current(now time.Time, r readings, peer digest) bool {
	original := g.target.original
	if g.target != r.completed || r.receipt.Outcome() != c.Completed || g.receipt != r.receipt ||
		original.Create.Check(r.scope, c.Create) != c.NoFailure || !original.Version.Valid() ||
		g.target.requestUID == "" || g.target.infraUID == "" || g.target.account == "" ||
		original.ImageID == "" || original.NetworkID == "" || g.target.account != r.account {
		return false
	}
	if len(r.instances) != 1 {
		return false
	}
	instance := r.instances[0]
	if instance.Binding != original.Create.Binding || !instance.Protected ||
		!instance.Running || instance.State != c.Present {
		return false
	}
	return g.target == r.assigned && peer == r.cert && peer == g.peer && peer != (digest{}) &&
		g.revision != "" && g.revision == r.revision && !g.start.IsZero() && !now.Before(g.start) &&
		g.end.Sub(g.start) <= 2*time.Minute && now.Before(g.end) && now.Before(r.until)
}

// One empty marker per VM, independent of reference, key and grant revision.
// Even a partial commit or lost response burns this VM's delivery slot.
// A single local filesystem is an experimental constraint, not HA storage.
func claim(dir string, vmID string) bool {
	key := sha256.Sum256([]byte(vmID))
	f, err := os.OpenFile(filepath.Join(dir, hex.EncodeToString(key[:])), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return false
	}
	synced := f.Sync()
	if f.Close() != nil || synced != nil {
		return false
	}
	parent, err := os.Open(dir)
	if err != nil {
		return false
	}
	synced = parent.Sync()
	return parent.Close() == nil && synced == nil
}

type exchange struct {
	grant      grant
	read       func() readings
	dir        string
	marker     []byte // Random synthetic probe only.
	audit      *log.Logger
	afterClaim func() // Fault injection at the irreversible boundary.
}

func (x exchange) authorized(req *http.Request, peer digest) bool {
	reading := x.read()
	return req.Context().Err() == nil && x.grant.current(time.Now(), reading, peer)
}

func (x exchange) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	deny := func() { x.audit.Print("denied"); w.WriteHeader(http.StatusForbidden) }
	if r.Method != http.MethodPost || r.RequestURI != "/claim" || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		deny()
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 65))
	if err != nil || len(raw) != 64 || sha256.Sum256(raw) != x.grant.locator {
		deny()
		return
	}
	peer := sha256.Sum256(r.TLS.VerifiedChains[0][0].Raw)
	if !x.authorized(r, peer) || !claim(x.dir, x.grant.target.original.Create.Binding.VMUUID) {
		deny()
		return
	}
	x.audit.Print("claimed")
	if x.afterClaim != nil {
		x.afterClaim()
	}
	if !x.authorized(r, peer) {
		deny()
		return
	}
	// A successful write is never interpreted as consumption or cleanup.
	w.Header().Set("Content-Type", "application/octet-stream")
	if _, err = w.Write(x.marker); err != nil {
		x.audit.Print("delivery-unknown")
	}
}
