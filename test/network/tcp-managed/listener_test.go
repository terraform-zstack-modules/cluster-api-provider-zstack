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
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	auto "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/frontend"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	lb "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/loadbalancer"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
)

const (
	front  = "10.88.0.10"
	first  = "10.88.0.11"
	second = "10.88.0.12"
	other  = "10.88.0.13"
	port   = ":6443"
)

func require(t *testing.T, b bool) {
	t.Helper()
	if !b {
		t.Fatal("fixture invariant failed")
	}
}

func makePKI(t *testing.T) (*x509.CertPool, []byte, func(int64) tls.Certificate) {
	key := func() *ecdsa.PrivateKey {
		k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require(t, e == nil)
		return k
	}
	k := key()
	template := func(n int64) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(n), NotBefore: time.Now().Add(-time.Minute),
			NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	}
	ca := template(1)
	ca.IsCA = true
	ca.BasicConstraintsValid = true
	ca.KeyUsage = x509.KeyUsageCertSign
	der, e := x509.CreateCertificate(rand.Reader, ca, ca, &k.PublicKey, k)
	require(t, e == nil)
	ca, e = x509.ParseCertificate(der)
	require(t, e == nil)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return pool, der, func(n int64) tls.Certificate {
		leaf := template(n)
		l := key()
		if n == 2 {
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		} else {
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			leaf.IPAddresses = []net.IP{net.ParseIP(front)}
		}
		b, e := x509.CreateCertificate(rand.Reader, leaf, ca, &l.PublicKey, k)
		require(t, e == nil)
		return tls.Certificate{Certificate: [][]byte{b}, PrivateKey: l}
	}
}

func listen(t *testing.T, addr string) net.Listener {
	l, e := net.Listen("tcp4", addr+port)
	require(t, e == nil)
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func serve(t *testing.T, addr string, cert tls.Certificate, pool *x509.CertPool, ready *atomic.Bool) *http.Server {
	l := tls.NewListener(listen(t, addr), &tls.Config{MinVersion: tls.VersionTLS13, ClientCAs: pool,
		ClientAuth: tls.RequireAndVerifyClientCert, Certificates: []tls.Certificate{cert}})
	s := &http.Server{ErrorLog: log.New(io.Discard, "", 0), ReadTimeout: 2 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !ready.Load() || r.URL.Path != "/readyz" || r.Host != front+port ||
				r.TLS.PeerCertificates[0].SerialNumber.Int64() != 2 {
				w.WriteHeader(503)
				return
			}
			_, _ = fmt.Fprint(w, "ok")
		})}
	t.Cleanup(func() { _ = s.Close() })
	go func() { _ = s.Serve(l) }()
	return s
}

func probe(src string, cfg *tls.Config) int64 {
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}, Timeout: time.Second}
	tr := &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return d.DialContext(ctx, "tcp4", front+port)
		}}
	prober := http.Client{Timeout: 2 * time.Second, Transport: tr}
	r, e := prober.Get("https://" + front + port + "/readyz")
	if e != nil {
		return 0
	}
	defer func() { _ = r.Body.Close() }()
	b, e := io.ReadAll(io.LimitReader(r.Body, 5))
	if e != nil || string(b) != "ok" || r.StatusCode != 200 {
		return 0
	}
	return r.TLS.PeerCertificates[0].SerialNumber.Int64()
}

type inventory struct {
	c.Compute
	lease.Lease
	denied bool
}

func (i *inventory) Current(context.Context, *approval.Plan) (lease.Lease, error) {
	return i.Lease, nil
}

func (i *inventory) Retiring(context.Context, approval.Target) (lease.Lease, error) {
	return i.Lease, nil
}

const nodeCIDR = "10.88.0.0/24"

func (i *inventory) Network(context.Context, network.Key) (cloud.EndpointNetwork, c.Reason) {
	return cloud.EndpointNetwork{Type: "L3BasicNetwork", DHCP: true, Userdata: true,
		Ranges: []network.Range{{NetworkID: i.NetworkID, CIDR: nodeCIDR,
			Start: "10.88.0.11", End: "10.88.0.90", Gateway: "10.88.0.1"}}}, c.NoFailure
}

func (i *inventory) VerifyMember(_ context.Context, k network.Key, m cloud.Member, live bool) c.Reason {
	if i.denied || k != i.Target().Key || m != i.member(m.Address) || live && m.Address == other {
		return c.Conflict
	}
	return c.NoFailure
}

func (i *inventory) member(ip string) cloud.Member {
	return cloud.Member{Address: ip, NICID: "nic-" + ip, Binding: c.Binding{Scope: i.Target().Key.Scope,
		ClusterUID: string(i.ClusterUID), VMUUID: "vm-" + ip, MachineUID: "machine-" + ip}}
}

func (i *inventory) grant(id string, a, b cloud.Member) auto.Delegation {
	g := cloud.Grant{Target: i.Target(), GrantID: id, Plan: cloud.Plan{ID: id, Old: a, New: b},
		ValidUntil: time.Now().UTC().Add(time.Minute), NodeCIDR: nodeCIDR, Reserved: front + "/32", IPSAN: front,
		ManagementCIDR: "10.89.0.0/24", PodCIDR: "10.90.0.0/16", ServiceCIDR: "10.91.0.0/16",
		Exclusive: true, DelegateMembers: true, ManagementRoute: true, NodeReturnRoute: true, HealthRoute: true}
	return auto.Delegation{Binding: i.Binding, AccountUUID: i.AccountUUID, Grant: g,
		ReservationRevision: i.ReservationRevision}
}

// A separate actor has its own grant but shares the exact routing table and revision.
type adapter struct {
	table               *lb.Listener
	grants              map[string]auto.Delegation
	external            cloud.Grant
	lose, race, blocked atomic.Bool
	writes              atomic.Int32
}

func (a *adapter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var q auto.Request
	if r.Method != http.MethodPost || r.URL.Path != "/capz/v1/members" || json.NewDecoder(r.Body).Decode(&q) != nil {
		w.WriteHeader(400)
		return
	}
	d, ok := a.grants[q.Expected.Grant.GrantID]
	if !ok || q.Expected != d {
		w.WriteHeader(403)
		return
	}
	g := d.Grant
	if q.Change != nil {
		if a.race.Swap(false) {
			p := a.external
			x := cloud.Change{Target: p.Target, GrantID: p.GrantID, Revision: a.table.Inventory().Revision,
				PlanID: p.Plan.ID, Member: p.Plan.New, Add: true}
			if (lb.Client{Store: a.table, Grant: p}).Apply(r.Context(), x) != c.NoFailure {
				w.WriteHeader(500)
				return
			}
		}
		if (lb.Client{Store: a.table, Grant: g}).Apply(r.Context(), *q.Change) != c.NoFailure {
			w.WriteHeader(409)
			return
		}
		a.writes.Add(1)
		if a.lose.Swap(false) {
			panic(http.ErrAbortHandler)
		}
	}
	rec, why := a.table.Read(r.Context(), g.Target, g.GrantID)
	if why != c.NoFailure {
		w.WriteHeader(403)
		return
	}
	_ = json.NewEncoder(w).Encode(auto.Reply{Nonce: q.Nonce, Current: d, Snapshot: rec.Snapshot,
		Added: &rec.Added, Removed: &rec.Removed})
}

func (a *adapter) proxy(l net.Listener) {
	for {
		in, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer func() { _ = in.Close() }()
			members := a.table.Inventory().Members
			if len(members) == 0 || a.blocked.Load() {
				return
			}
			out, err := net.DialTimeout("tcp4", members[len(members)-1].Address+port, time.Second)
			if err != nil {
				return
			}
			defer func() { _ = out.Close() }()
			_ = in.SetDeadline(time.Now().Add(3 * time.Second))
			_ = out.SetDeadline(time.Now().Add(3 * time.Second))
			go func() { _, _ = io.Copy(out, in); _ = out.(*net.TCPConn).CloseWrite() }()
			_, _ = io.Copy(in, out)
		}()
	}
}

func (i *inventory) controller(t *testing.T, a *adapter) auto.Controller {
	roots, _, issue := makePKI(t)
	server := httptest.NewUnstartedServer(a)
	server.TLS = &tls.Config{ClientCAs: roots,
		ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	t.Cleanup(server.Close)
	return auto.Controller{Authority: i, Created: i.created, Origin: server.URL, Listener: auto.Credentials{
		Roots: server.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs, Certificate: issue(2)}}
}

func TestIsolatedTCP(t *testing.T) {
	if os.Getenv("CAPZ_NETNS") != "isolated" {
		t.Skip("requires isolated.sh private network namespace")
	}
	interfaces, err := net.Interfaces()
	require(t, os.Geteuid() != 0 && err == nil && len(interfaces) == 1 && interfaces[0].Name == "lo")
	for _, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
		t.Run(string(platform), func(t *testing.T) { exercise(t, platform) })
	}
}

func exercise(t *testing.T, platform c.Platform) {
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
	external := i.grant("external", cloud.Member{}, i.member(other))
	a := &adapter{external: external.Grant,
		grants: map[string]auto.Delegation{"attach": attach, "swap": swap, "remove": remove}}
	var why c.Reason
	a.table, why = lb.NewListener(cloud.Snapshot{Target: i.Target(), Members: []cloud.Member{},
		Exclusive: true, DelegateMembers: true, PassThrough: true}, attach.Grant, swap.Grant, remove.Grant, external.Grant)
	require(t, why == c.NoFailure)
	ctl := i.controller(t, a)
	ca, der, issue := makePKI(t)
	cfg := &tls.Config{RootCAs: ca, ServerName: front, MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{issue(2)}}
	var up, candidate atomic.Bool
	up.Store(true)
	old := serve(t, first, issue(3), ca, &up)
	serve(t, second, issue(4), ca, &candidate)
	serve(t, other, issue(5), ca, &up)
	entry := listen(t, front)
	go a.proxy(entry)
	ctl.Original = auto.Credentials{Roots: ca, Certificate: cfg.Certificates[0]}
	p := &approval.Plan{}
	p.Target.Key.Namespace, p.Target.Key.Name, p.Target.UID = i.Namespace, i.Name, i.RequestUID
	step := func(d auto.Delegation, done bool, reason c.Reason, writes int32) {
		t.Helper()
		var ok bool
		var r c.Reason
		if d.Retiring {
			ok, r = ctl.Retire(t.Context(), i, p.Target, d)
		} else {
			ok, r = ctl.Reconcile(t.Context(), i, p, d)
		}
		if ok != done || r != reason || a.writes.Load() != writes {
			t.Fatalf("step %s done %t reason %d writes %d", d.Grant.GrantID, ok, r, a.writes.Load())
		}
	}
	verify := func(id int64) {
		t.Helper()
		for _, src := range []string{"10.89.0.21", first, second} {
			require(t, probe(src, cfg) == id)
		}
	}
	verify(0)
	ctl.Created = nil
	step(attach, false, c.PermissionDenied, 0)
	for _, mode := range []string{"accepted", "swap job", "missing job", "vm", "network", "changed", "before-write"} {
		reads := 0
		ctl.Created = func(ctx context.Context, b c.Binding) (auto.Creation, error) {
			record, err := i.created(ctx, b)
			reads++
			switch mode {
			case "swap job":
				record.OriginalTaskID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
				record.Receipt = c.NewReceipt(c.Completed, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", c.NoFailure)
			case "missing job":
				record.OriginalTaskID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			case "accepted":
				record.Receipt = c.NewReceipt(c.Accepted, "task", c.NoFailure)
			case "vm":
				record.Operation.Binding.VMUUID = "foreign-vm"
			case "network":
				record.NetworkID = "foreign-network"
			case "changed":
				if reads > 1 {
					record.Operation.ID = "replaced-operation"
				}
			case "before-write":
				if reads > 2 {
					record.Receipt = c.Receipt{}
				}
			}
			return record, err
		}
		step(attach, false, c.PermissionDenied, 0)
	}
	ctl.Created = i.created
	stale := attach
	stale.Grant.Plan.New.Address = second
	step(stale, false, c.Conflict, 0)
	i.denied = true
	step(attach, false, c.Conflict, 0)
	i.denied = false
	step(attach, false, c.NoFailure, 1)
	step(attach, true, c.NoFailure, 1)
	verify(3)
	verifyObserver(t, platform, der, cfg.Certificates[0])
	bad := cfg.Clone()
	bad.ServerName = second
	require(t, probe(first, bad) == 0)
	bad = cfg.Clone()
	bad.Certificates = nil
	require(t, probe(first, bad) == 0)
	bad = cfg.Clone()
	bad.RootCAs = x509.NewCertPool()
	require(t, probe(first, bad) == 0)
	step(swap, false, c.InvalidResponse, 1)
	candidate.Store(true)
	start := time.Now()
	require(t, old.Close() == nil)
	verify(0)
	a.lose.Store(true)
	step(swap, false, c.TransportFailure, 2)
	require(t, slices.Equal(a.table.Inventory().Members, []cloud.Member{m, n}))
	verify(4)
	t.Logf("synthetic inventory, stop to original mTLS readyz on three source addresses %s", time.Since(start))
	// Direct readiness alone must never authorize withdrawing the old member.
	a.blocked.Store(true)
	step(swap, false, c.TransportFailure, 2)
	require(t, slices.Equal(a.table.Inventory().Members, []cloud.Member{m, n}))
	a.blocked.Store(false)
	step(swap, false, c.NoFailure, 3)
	step(swap, true, c.NoFailure, 3)
	verify(4)
	verifyObserver(t, platform, der, cfg.Certificates[0])
	a.race.Store(true)
	step(remove, false, c.Conflict, 3)
	require(t, slices.Equal(a.table.Inventory().Members, []cloud.Member{n, external.Grant.Plan.New}))
	a.lose.Store(true)
	step(remove, false, c.TransportFailure, 4)
	step(remove, true, c.NoFailure, 4)
	step(remove, true, c.NoFailure, 4)
	require(t, slices.Equal(a.table.Inventory().Members, []cloud.Member{external.Grant.Plan.New}))
	verify(5)
}

func verifyObserver(t *testing.T, platform c.Platform, der []byte, client tls.Certificate) {
	t.Helper()
	key, err := x509.MarshalPKCS8PrivateKey(client.PrivateKey)
	require(t, err == nil)
	encode := func(kind string, data []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}))
	}
	q := observation{Platform: platform, Address: front, Samples: 2, CA: encode("CERTIFICATE", der),
		Cert: encode("CERTIFICATE", client.Certificate[0]), Key: encode("PRIVATE KEY", key)}
	data, err := json.Marshal(q)
	require(t, err == nil && observe(bytes.NewReader(data), io.Discard))
}

func (i *inventory) created(_ context.Context, b c.Binding) (auto.Creation, error) {
	return auto.Creation{Operation: c.Operation{Binding: b, Action: c.Create, ID: "create-" + b.VMUUID},
		Receipt: c.NewReceipt(c.Completed, "", c.NoFailure), NetworkID: i.NetworkID}, nil
}
func (i *inventory) ResolveMember(ctx context.Context, k network.Key, op c.Operation,
	receipt c.Receipt) (cloud.Member, c.Reason) {
	for _, ip := range []string{first, second, other} {
		m := i.member(ip)
		if m.Binding == op.Binding && receipt.Outcome() == c.Completed {
			return m, i.VerifyMember(ctx, k, m, true)
		}
	}
	return cloud.Member{}, c.Conflict
}
