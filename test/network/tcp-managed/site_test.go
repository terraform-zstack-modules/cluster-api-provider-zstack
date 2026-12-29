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

package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	auto "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/frontend"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

const control = front + ":9443"

type daemon struct {
	t          *testing.T
	bin, dir   string
	cmd        *exec.Cmd
	external   tls.Certificate
	controller auto.Controller
}

func (d *daemon) command(verb string, data any) error {
	d.t.Helper()
	raw, err := json.Marshal(data)
	require(d.t, err == nil)
	cmd := exec.CommandContext(d.t.Context(), d.bin, verb, d.dir)
	cmd.Stdin = bytes.NewReader(raw)
	return cmd.Run()
}

func (d *daemon) stop() {
	if d.cmd != nil {
		_ = d.cmd.Process.Kill()
		_ = d.cmd.Wait()
		d.cmd = nil
	}
}
func (d *daemon) start() {
	d.t.Helper()
	d.stop()
	d.cmd = exec.CommandContext(d.t.Context(), d.bin, "serve", d.dir)
	require(d.t, d.cmd.Start() == nil)
	for range 100 {
		conn, err := net.DialTimeout("tcp4", front+port, 50*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	d.t.Fatal("listener did not start")
}

func deploy(t *testing.T, i *inventory) *daemon {
	roots, ca, issue := makePKI(t)
	server := issue(3)
	key, err := x509.MarshalPKCS8PrivateKey(server.PrivateKey)
	require(t, err == nil)
	d := &daemon{t: t, dir: t.TempDir(), bin: os.Getenv("CAPZ_SITE_LISTENER"),
		external: issue(2), controller: auto.Controller{Authority: i, Created: i.created, Origin: "https://" + control,
			Listener: auto.Credentials{Roots: roots, Certificate: issue(2)}}}
	t.Cleanup(d.stop)
	require(t, os.Chmod(d.dir, 0700) == nil)
	write := func(name, kind string, data []byte) {
		block := pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data})
		require(t, os.WriteFile(filepath.Join(d.dir, name), block, 0600) == nil)
	}
	write("control.crt", "CERTIFICATE", server.Certificate[0])
	write("control.key", "PRIVATE KEY", key)
	write("clients.pem", "CERTIFICATE", ca)
	network, _ := i.Network(t.Context(), i.Target().Key)
	site := map[string]any{"Control": control, "Target": i.Target(), "Network": network, "Binding": i.Binding,
		"AccountUUID": i.AccountUUID, "ReservationRevision": i.ReservationRevision}
	require(t, d.command("init", site) == nil && d.command("init", site) != nil)
	return d
}

func (d *daemon) grants(grants ...auto.Delegation) error {

	list := make([]any, 0, len(grants))
	for _, g := range grants {
		cert := d.controller.Listener.Certificate.Certificate[0]
		if g.Grant.Plan.New.Address == other || g.Grant.Plan.Old.Address == other {
			cert = d.external.Certificate[0]
		}
		list = append(list, map[string]any{"ClientSHA256": fmt.Sprintf("%x", sha256.Sum256(cert)), "Delegation": g})
	}
	return d.command("authorize", list)
}

func (d *daemon) exchange(g auto.Delegation, x *cloud.Change, status int) auto.Reply {
	d.t.Helper()
	creds := d.controller.Listener
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: creds.Roots,
		Certificates: []tls.Certificate{creds.Certificate}},
		DisableKeepAlives: true}
	const nonce = "isolated"
	raw, err := json.Marshal(auto.Request{Expected: g, Change: x, Nonce: nonce})
	require(d.t, err == nil)
	url := d.controller.Origin + "/capz/v1/members"
	req, err := http.NewRequestWithContext(d.t.Context(), http.MethodPost, url, bytes.NewReader(raw))
	require(d.t, err == nil)
	req.Header.Set("Content-Type", "application/json")
	resp, err := tr.RoundTrip(req)
	require(d.t, err == nil)
	defer func() { _ = resp.Body.Close() }()
	require(d.t, resp.StatusCode == status)
	var reply auto.Reply
	if status == http.StatusOK {
		require(d.t, json.NewDecoder(resp.Body).Decode(&reply) == nil && reply.Nonce == nonce)
	} else {
		data, err := io.ReadAll(resp.Body)
		require(d.t, err == nil && len(data) == 0)
	}
	return reply
}

func TestSiteListener(t *testing.T) {
	if os.Getenv("CAPZ_NETNS") != "isolated" {
		t.Skip("requires isolated.sh")
	}
	nics, err := net.Interfaces()
	require(t, err == nil && len(nics) == 1 && nics[0].Name == "lo" && os.Geteuid() != 0)
	for _, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
		t.Run(string(platform), func(t *testing.T) { liveDaemon(t, platform, false) })
		t.Run(string(platform)+"-fallback", func(t *testing.T) { liveDaemon(t, platform, true) })
	}
}

func liveDaemon(t *testing.T, platform c.Platform, checkFallback bool) {
	i := &inventory{Lease: lease.Lease{Binding: lease.Binding{RequestUID: "req", ClusterUID: "cl",
		InfrastructureUID: "infra"},
		Namespace: "ns", Name: "name", ReservationRevision: "rev",
		Frontend: lease.Frontend{Site: lease.Site{Platform: platform, ServerVersion: "test", ConnectionID: "conn",
			AccountUUID: "account", Project: "project", NetworkID: "net"},
			Host: front, Port: 6443, Mode: lease.ExternalTCP, ReservationID: "res",
			FrontendID: "front", ListenerID: "tcp", Owner: "admin"}}}
	m, n := i.member(first), i.member(second)
	attach := i.grant("attach", cloud.Member{}, m)
	swap := i.grant("swap", m, n)
	remove := i.grant("remove", n, cloud.Member{})
	remove.Retiring = true
	external := i.grant("other", cloud.Member{}, i.member(other))
	d := deploy(t, i)
	require(t, d.grants(attach, swap, remove, external) == nil)
	d.start()
	root, _, issue := makePKI(t)
	cfg := &tls.Config{RootCAs: root, Certificates: []tls.Certificate{issue(2)}, ServerName: front,
		MinVersion: tls.VersionTLS13}
	d.controller.Original = auto.Credentials{Roots: root, Certificate: cfg.Certificates[0]}
	var ready atomic.Bool
	ready.Store(true)
	old := serve(t, first, issue(3), root, &ready)
	candidate := serve(t, second, issue(4), root, &ready)
	serve(t, other, issue(5), root, &ready)
	p := &approval.Plan{}
	p.Target.Key.Namespace, p.Target.Key.Name, p.Target.UID = i.Namespace, i.Name, i.RequestUID
	step := func(g auto.Delegation, done bool) {
		t.Helper()
		var ok bool
		var r c.Reason
		if g.Retiring {
			ok, r = d.controller.Retire(t.Context(), i, p.Target, g)
		} else {
			ok, r = d.controller.Reconcile(t.Context(), i, p, g)
		}
		if ok != done || r != c.NoFailure {
			t.Fatalf("reconcile done=%t reason=%d", ok, r)
		}
	}
	step(attach, false)
	step(attach, true)
	require(t, probe(first, cfg) == 3)
	if checkFallback {
		// A TCP fallback must preserve service but invalidate the candidate proof.
		step(swap, false)
		checkpoint := d.exchange(swap, nil, 200)
		require(t, candidate.Close() == nil && probe(first, cfg) == 3)
		fallback := d.exchange(swap, nil, 200)
		require(t, fallback.Snapshot.Revision != checkpoint.Snapshot.Revision && len(fallback.Snapshot.Members) == 2)
		d.exchange(swap, &cloud.Change{Target: i.Target(), GrantID: swap.Grant.GrantID,
			Revision: checkpoint.Snapshot.Revision, PlanID: swap.Grant.Plan.ID, Member: m}, 409)
		serve(t, second, issue(4), root, &ready)
	}
	start := time.Now()
	if checkFallback {
		require(t, old.Close() == nil)
	} else {
		require(t, old.Close() == nil && probe(second, cfg) == 0)
		step(swap, false)
	}
	before := d.exchange(swap, nil, 200)
	require(t, *before.Added && !*before.Removed && len(before.Snapshot.Members) == 2)
	d.start()
	recovered := d.exchange(swap, nil, 200)
	require(t, *recovered.Added && before.Snapshot.Revision == recovered.Snapshot.Revision)
	for _, src := range []string{"10.89.0.21", first, second} {
		require(t, probe(src, cfg) == 4)
	}
	t.Logf("isolated replacement including forced restart and original mTLS checks: %s", time.Since(start))
	step(swap, false)
	step(swap, true)
	stale := d.exchange(remove, nil, 200)
	d.exchange(external, nil, 403)
	current := d.controller.Listener.Certificate
	d.controller.Listener.Certificate = d.external
	d.exchange(remove, nil, 403)
	ext := external.Grant
	d.exchange(external, &cloud.Change{Target: i.Target(), GrantID: ext.GrantID, Revision: stale.Snapshot.Revision,
		PlanID: ext.Plan.ID, Member: ext.Plan.New, Add: true}, 200)
	d.controller.Listener.Certificate = current
	x := cloud.Change{Target: i.Target(), GrantID: remove.Grant.GrantID, Revision: stale.Snapshot.Revision,
		PlanID: remove.Grant.Plan.ID, Member: n}
	d.exchange(remove, &x, 409)
	step(remove, false)
	d.start()
	step(remove, true)
	step(remove, true)
	require(t, probe(second, cfg) == 5)
	require(t, d.grants() == nil)
	d.exchange(remove, nil, 403)
	require(t, d.grants(remove) != nil && probe(first, cfg) == 5)
	d.status(1, 0)
	// Independent owner removes its own last member after the tenant retired.
	release := i.grant("release", ext.Plan.New, cloud.Member{})
	release.Retiring = true
	require(t, d.grants(release) == nil)
	d.exchange(release, nil, 403)
	d.controller.Listener.Certificate = d.external
	step(release, false)
	d.start()
	step(release, true)
	empty := d.exchange(release, nil, 200)
	require(t, *empty.Removed && empty.Snapshot.Members != nil && len(empty.Snapshot.Members) == 0)
	d.status(0, 1)
	require(t, d.grants() == nil && probe(first, cfg) == 0)
	d.status(0, 0)
}

func (d *daemon) status(members, enabled int) {
	d.t.Helper()
	raw, err := exec.CommandContext(d.t.Context(), d.bin, "status", d.dir).Output()
	var report struct {
		Members, Enabled int
		Replacing        bool
		Revision         string
	}
	require(d.t, err == nil && json.Unmarshal(raw, &report) == nil && report.Revision != "" && !report.Replacing &&
		report.Members == members && report.Enabled == enabled)
}
