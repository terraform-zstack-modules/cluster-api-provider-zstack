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

// Command site-listener is a standalone TCP passthrough with an independent
// mTLS control plane. It runs on a dedicated frontend, never a compute node.
package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"time"

	auto "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/frontend"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	lb "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/loadbalancer"
)

const port = ":6443"

func main() {
	if len(os.Args) != 3 || run(os.Args[1], directory(os.Args[2]), os.Stdin) != nil {
		_, _ = fmt.Fprintln(os.Stderr, "site-listener: operation failed")
		os.Exit(1)
	}
}

func run(command string, d directory, input io.Reader) error {
	switch command {
	case "init":
		var cfg site
		data, err := read(input, inputLimit)
		if err != nil || decode(data, &cfg) != nil || !cfg.valid() {
			return errRejected
		}
		return d.transaction(true, func(s *state) (bool, error) {
			*s = state{Site: cfg, Revision: rand.Text(), Members: []cloud.Member{}, Grants: map[string]entry{}}
			return true, nil
		})
	case "authorize":
		var grants []policy
		data, err := read(input, inputLimit)
		if err != nil || decode(data, &grants) != nil {
			return errRejected
		}
		return d.transaction(false, func(s *state) (bool, error) { return true, s.replace(grants) })
	case "status":
		current, err := d.inspect(site{})
		if err != nil {
			return errRejected
		}
		return json.NewEncoder(os.Stdout).Encode(current.summary())
	case "serve":
		return serve(d, nil)
	case "observed":
		return runObserved(d, input)
	case "projected":
		return runProjected(d, input)
	default:
		return errRejected
	}
}

func controlTLS(d directory) (*tls.Config, error) {
	readFile := func(name string) ([]byte, error) { return private(filepath.Join(string(d), name), inputLimit) }
	cert, e1 := readFile("control.crt")
	key, e2 := readFile("control.key")
	defer clear(key)
	roots, e3 := readFile("clients.pem")
	pool := x509.NewCertPool()
	pair, err := tls.X509KeyPair(cert, key)
	if e1 != nil || e2 != nil || e3 != nil || err != nil || !pool.AppendCertsFromPEM(roots) {
		return nil, errRejected
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, ClientCAs: pool,
		ClientAuth: tls.RequireAndVerifyClientCert, SessionTicketsDisabled: true}, nil
}

type server struct {
	source   *projectionSource
	dir      directory
	pin      site
	observer *observer
}

func serve(d directory, source *projectionSource) error {
	state, err := d.inspect(site{})
	if err != nil {
		return errRejected
	}
	s := server{dir: d, pin: state.Site, source: source}
	return s.listen(state.Site.Target.Address, state.Site.Control)
}
func (s server) listen(address, controlAddress string) error {
	cfg, err := controlTLS(s.dir)
	if err != nil {
		return errRejected
	}
	frontend, err := net.Listen("tcp4", address+port)
	if err != nil {
		return errRejected
	}
	defer func() { _ = frontend.Close() }()
	control, err := tls.Listen("tcp4", controlAddress, cfg)
	if err != nil {
		return errRejected
	}
	defer func() { _ = control.Close() }()
	api := http.Server{Handler: s, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second,
		IdleTimeout: 5 * time.Second, MaxHeaderBytes: 8192, ErrorLog: log.New(io.Discard, "", 0)}
	api.SetKeepAlivesEnabled(false)
	defer func() { _ = api.Close() }()
	if s.observer != nil {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go s.observer.poll(ctx, s.dir)
	}
	done := make(chan error, 2)
	go func() { done <- api.Serve(control) }()
	go func() { done <- s.route(frontend) }()
	return <-done
}

// A missing or null boolean must never decode as a request to remove a member.
func explicitChange(raw []byte) bool {
	var shape struct{ Change *struct{ Add *bool } }
	return json.Unmarshal(raw, &shape) == nil && shape.Change != nil && shape.Change.Add != nil
}

func (s server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	code := http.StatusForbidden
	var grant, op, nonce string
	defer func() { log.Printf("listener grant=%s operation=%s request=%s status=%d", grant, op, nonce, code) }()
	if r.Method != http.MethodPost || r.RequestURI != "/capz/v1/members" ||
		r.Header.Get("Content-Type") != "application/json" ||
		r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
		w.WriteHeader(code)
		return
	}
	var q auto.Request
	raw, err := read(r.Body, inputLimit)
	if err != nil || decode(raw, &q) != nil || q.Nonce == "" || len(q.Nonce) > 128 ||
		q.Change != nil && !explicitChange(raw) {
		code = http.StatusBadRequest
		w.WriteHeader(code)
		return
	}
	grant = digest([]byte(q.Expected.Grant.GrantID))
	nonce = digest([]byte(q.Nonce))
	op = "read"
	if q.Change != nil {
		op = "remove"
		if q.Change.Add {
			op = "add"
		}
	}
	p := policy{ClientSHA256: digest(r.TLS.PeerCertificates[0].Raw), Delegation: q.Expected}
	expires := r.TLS.PeerCertificates[0].NotAfter
	for _, cert := range r.TLS.VerifiedChains[0] {
		if cert.NotAfter.Before(expires) {
			expires = cert.NotAfter
		}
	}
	ctx, cancel := context.WithDeadline(r.Context(), expires)
	defer cancel()
	out, code := s.execute(ctx, p, q)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if code == http.StatusOK {
		_ = json.NewEncoder(w).Encode(out)
	}
}

func (s server) execute(ctx context.Context, p policy, q auto.Request) (auto.Reply, int) {
	var out auto.Reply
	reason := c.NoFailure
	err := s.dir.transaction(false, func(st *state) (bool, error) {
		if st.Fenced || s.observer == nil && !reflect.DeepEqual(s.pin, st.Site) ||
			s.observer != nil && (!s.observer.current(ctx, st.Site, p) || !accept(st, p)) {
			return false, errRejected
		}
		if s.source != nil && !s.source.authorize(st, p) {
			return false, errRejected
		}
		store := tx{st, p}
		g := p.Delegation.Grant
		rec, r := store.Read(ctx, g.Target, g.GrantID)
		if r != c.NoFailure {
			reason = r
			return false, nil
		}
		if q.Change != nil {
			if reason = (lb.Client{Store: store, Grant: g}).Apply(ctx, *q.Change); reason != c.NoFailure {
				return false, nil
			}
			rec, reason = store.Read(ctx, g.Target, g.GrantID)
			if reason != c.NoFailure {
				return false, nil
			}
		}
		current := st.Grants[g.GrantID].Policy.Delegation
		out = auto.Reply{Nonce: q.Nonce, Current: current, Snapshot: rec.Snapshot,
			Added: &rec.Added, Removed: &rec.Removed}
		if s.observer != nil && q.Change != nil {
			before := st.canCommit
			st.canCommit = func() bool { return before != nil && before() && s.observer.current(ctx, st.Site, p) }
		} else if s.source != nil && q.Change != nil {
			before := st.canCommit
			st.canCommit = func() bool { return before != nil && before() && s.source.matches(st.Site, p) }
		}
		return q.Change != nil, nil
	})
	switch {
	case err != nil:
		return auto.Reply{}, http.StatusServiceUnavailable
	case reason == c.Conflict:
		return auto.Reply{}, http.StatusConflict
	case reason != c.NoFailure:
		return auto.Reply{}, http.StatusForbidden
	default:
		return out, http.StatusOK
	}
}

func (s server) route(front net.Listener) error {
	slots := make(chan struct{}, 1024)
	for {
		conn, err := front.Accept()
		if err != nil {
			return err
		}
		select {
		case slots <- struct{}{}:
			go func() { defer func() { <-slots }(); s.proxy(conn) }()
		default:
			_ = conn.Close()
		}
	}
}

// Each new connection observes the same committed snapshot as control reads.
// Dial the candidate first. Before serving any fallback, invalidate all
// overlapping probes by changing the snapshot revision. Reconciliation
// compares revisions before retiring the old backend. Never replay bytes.
func (s server) proxy(in net.Conn) {
	s.proxyPort(in, port)
}

func (s server) proxyPort(in net.Conn, service string) {
	if s.observer != nil {
		s.observer.streams.Add(1)
		defer s.observer.streams.Add(-1)
	}
	defer func() { _ = in.Close() }()
	st, err := s.dir.inspect(s.pin)
	if err != nil || st.Fenced || len(st.Members) == 0 || s.observer != nil && !s.observer.local(st.Site) {
		return
	}
	s.pin = st.Site
	ctx := context.Background()
	r := &route{pin: st.Site, in: in}
	if s.observer != nil {
		ctx, r.cancel = context.WithCancel(ctx)
		defer r.cancel()
		if !s.observer.track(r) {
			return
		}
		defer s.observer.untrack(r)
	}
	members := st.Members
	var candidate cloud.Member
	var pending string
	for id, e := range st.Grants {
		if e.replacing() {
			pending = id
			candidate = e.Policy.Delegation.Grant.Plan.New
			members = slices.DeleteFunc(slices.Clone(members), func(m cloud.Member) bool { return m == candidate })
			members = append(members, candidate)
			break
		}
	}
	for _, member := range slices.Backward(members) {
		out, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp4", member.Address+service)
		if err == nil && s.observer != nil && !s.observer.attach(r, out) {
			_ = out.Close()
			return
		}
		if err != nil && ctx.Err() != nil {
			return
		}
		if err != nil {
			if member == candidate && s.fenceFallback(st, pending) != nil {
				return
			}
			continue
		}
		defer func() { _ = out.Close() }()
		done := make(chan struct{})
		go func() {
			_, _ = io.Copy(out, in)
			_ = out.(*net.TCPConn).CloseWrite()
			close(done)
		}()
		_, _ = io.Copy(in, out)
		_ = in.SetReadDeadline(time.Now())
		_ = out.SetWriteDeadline(time.Now())
		<-done
		return
	}
}

func (s server) fenceFallback(observed state, pending string) error {
	return s.dir.transaction(false, func(st *state) (bool, error) {
		// Concurrent failed dials can advance the revision without changing
		// the route. Each fallback must fence even a newly started probe.
		current := st.Grants[pending]
		if !reflect.DeepEqual(st.Site, s.pin) || !slices.Equal(st.Members, observed.Members) ||
			!current.replacing() || current.Policy != observed.Grants[pending].Policy {
			return false, errRejected
		}
		st.Revision = rand.Text()
		return true, nil
	})
}
