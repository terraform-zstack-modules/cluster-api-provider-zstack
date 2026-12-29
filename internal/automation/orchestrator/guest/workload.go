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

package guest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	auth "k8s.io/api/authentication/v1"
	coord "k8s.io/api/coordination/v1"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/remotecommand"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/cni"
	nv "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/nodeverify"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
)

type cluster struct {
	api       client.Client
	config    *rest.Config
	transport *http.Transport
	system    types.UID
}

func (w *cluster) close() {
	w.transport.CloseIdleConnections()
	clear(w.config.KeyData)
}

var digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func connect(ctx context.Context, mgmt delivery.ManagementTarget, p cni.Plan, a cni.Authority) (*cluster, error) {
	t := p.Target
	ep, err := netip.ParseAddrPort(strings.TrimPrefix(t.Server, "https://"))
	if err != nil || ep.Port() != 6443 || !ep.Addr().Is4() || !ep.Addr().IsGlobalUnicast() || t.Server != "https://"+ep.String() ||
		mgmt.Server == "" || mgmt.Server == t.Server || mgmt.SystemUID == "" || t.SystemUID == "" || string(mgmt.SystemUID) == t.SystemUID ||
		!digestPattern.MatchString(mgmt.CASHA256) || strings.TrimPrefix(mgmt.CASHA256, "sha256:") == strings.TrimPrefix(p.CASHA256, "sha256:") || p.CASHA256 != fmt.Sprintf("sha256:%x", sha256.Sum256(a.CA)) || p.ClusterUID == "" || mgmt != p.Management {
		return nil, errDenied
	}
	pair, err := tls.X509KeyPair(a.Certificate, a.Key)
	pool := x509.NewCertPool()
	cert, trailing := pem.Decode(a.CA)
	if err != nil || cert == nil || cert.Type != "CERTIFICATE" || len(trailing) > 0 || !bytes.Equal(pem.EncodeToMemory(cert), a.CA) || !pool.AppendCertsFromPEM(a.CA) {
		return nil, errDenied
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}}
	hc := &http.Client{Transport: tr, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	cfg := &rest.Config{Host: t.Server, WarningHandler: rest.NoWarnings{}, Proxy: func(*http.Request) (*url.URL, error) { return nil, nil }}
	api, err := client.New(cfg, client.Options{HTTPClient: hc})
	var ns core.Namespace
	if err != nil || api.Get(ctx, client.ObjectKey{Name: meta.NamespaceSystem}, &ns) != nil || string(ns.UID) != t.SystemUID || ns.DeletionTimestamp != nil {
		tr.CloseIdleConnections()
		return nil, errDenied
	}
	cfg.TLSClientConfig = rest.TLSClientConfig{CAData: a.CA, CertData: a.Certificate, KeyData: a.Key}
	return &cluster{api, cfg, tr, ns.UID}, nil
}

// Expose a typed, read-only loan. TokenReview is the single non-persisting
// create and must use the audience of the pinned cluster.
type loan struct {
	w   *cluster
	pod nv.ObserverPod
}

func (l loan) Get(ctx context.Context, k client.ObjectKey, o client.Object, opts ...client.GetOption) error {
	if len(opts) != 0 {
		return errDenied
	}
	var expected client.ObjectKey
	switch o.(type) {
	case *core.Namespace:
		expected.Name = meta.NamespaceSystem
	case *core.Pod:
		expected = client.ObjectKey{Namespace: nv.ObserverNamespace, Name: l.pod.Name}
	case *core.ServiceAccount:
		expected = client.ObjectKey{Namespace: nv.ObserverNamespace, Name: nv.ObserverAccount}
	case *coord.Lease:
		expected = client.ObjectKey{Namespace: "kube-node-lease", Name: l.pod.NodeName}
	default:
		return errDenied
	}
	if k != expected {
		return errDenied
	}
	return l.w.api.Get(ctx, k, o)
}
func (l loan) List(ctx context.Context, o client.ObjectList, opts ...client.ListOption) error {
	if _, ok := o.(*core.NodeList); !ok || len(opts) != 0 {
		return errDenied
	}
	return l.w.api.List(ctx, o)
}
func (l loan) Create(ctx context.Context, o client.Object, opts ...client.CreateOption) error {
	tr, ok := o.(*auth.TokenReview)
	if !ok || len(opts) != 0 || len(tr.Spec.Audiences) != 1 || tr.Spec.Audiences[0] != nv.Audience(l.w.system) {
		return errDenied
	}
	return l.w.api.Create(ctx, o)
}

type limited struct {
	mu       sync.Mutex
	buf      bytes.Buffer
	maxBytes int
	failed   bool
}

func (l *limited) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failed || len(b) > l.maxBytes-l.buf.Len() {
		l.failed = true
		return 0, errDenied
	}
	return l.buf.Write(b)
}

func (l loan) Projection(ctx context.Context, pod nv.ObserverPod) ([]byte, error) {
	return l.exec(ctx, pod, nil)
}
func (l loan) Observe(ctx context.Context, pod nv.ObserverPod, b []byte) ([]byte, error) {
	if _, err := wire.ParseChallenge(b, time.Now()); err != nil {
		return nil, errDenied
	}
	return l.exec(ctx, pod, b)
}

func (l loan) exec(ctx context.Context, pod nv.ObserverPod, input []byte) ([]byte, error) {
	if pod != l.pod || !l.current(ctx) {
		return nil, errDenied
	}
	q := url.Values{"stdout": {"true"}}
	out := &limited{maxBytes: 8192}
	defer func() { out.mu.Lock(); defer out.mu.Unlock(); out.failed = true; clear(out.buf.Bytes()) }()
	opts := remotecommand.StreamOptions{Stdout: out}
	if input == nil {
		q.Set("container", "poll")
		q["command"] = []string{"/bin/cat", "/auth/token"}
	} else {
		q.Set("container", "observe")
		q.Set("command", binary)
		q.Set("stdin", "true")
		opts.Stdin = bytes.NewReader(input)
		out.maxBytes = wire.MaxBytes
	}
	// The v5 WebSocket protocol supports closing stdin without terminating
	// stdout. Never fall back to SPDY or forward to a different origin.
	endpoint := l.w.config.Host + "/api/v1/namespaces/" + nv.ObserverNamespace + "/pods/" + url.PathEscape(pod.Name) + "/exec?" + q.Encode()
	ex, err := remotecommand.NewWebSocketExecutor(l.w.config, http.MethodGet, endpoint)
	if err != nil {
		return nil, errDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if ex.StreamWithContext(ctx, opts) != nil || !l.current(ctx) {
		return nil, errDenied
	}
	out.mu.Lock()
	defer out.mu.Unlock()
	if out.failed || out.buf.Len() == 0 {
		return nil, errDenied
	}
	return bytes.Clone(out.buf.Bytes()), nil
}
