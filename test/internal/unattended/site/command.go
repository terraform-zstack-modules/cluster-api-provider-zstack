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
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	auth "k8s.io/api/authentication/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/uuid"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	u "github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/unattended"
)

// Command is configured by the station operator, never by a tenant or
// a capture. The trusted reader runs with a separate, fixed credential set.
type Command struct {
	Archive, Exchange, Reader, ReaderDigest, Candidate, Platform string
	Previous                                                     u.Checkpoint
}

func (c Command) Run(ctx context.Context) (u.Report, error) {
	a, err := openPrivate(c.Archive)
	if err != nil {
		return u.Report{}, err
	}
	defer func() { _ = a.Close() }()
	x, err := openPrivate(c.Exchange)
	if err != nil {
		return u.Report{}, err
	}
	defer func() { _ = x.Close() }()
	left, e1 := a.Stat(".")
	right, e2 := x.Stat(".")
	if e1 != nil || e2 != nil || os.SameFile(left, right) || !c.readerOK() {
		return u.Report{}, u.ErrEvidence
	}
	s := station{archive: a, exchange: x}
	return (Campaign{Platform: c.Platform, Candidate: c.Candidate, Recorder: s, NewID: func() string { return string(uuid.NewUUID()) }, ColdStart: func(ctx context.Context, p u.Plan, id string) (Session, error) { return c.start(ctx, s, p, id) }}).Run(ctx, c.Previous)
}

// Boot is collected after cold boot. No API credential, path, executable,
// or tenant-selected role is accepted from this record.
type Boot struct {
	Attempt, Plan, Origin, Server, CASHA256, Username, UserUID string
	Key                                                        client.ObjectKey
	Spec                                                       infra.ZStackClusterRequestSpec
}

func (b Boot) actor(ctx context.Context, x *os.Root) (client.Client, error) {
	ip, err := netip.ParseAddrPort(strings.TrimPrefix(b.Server, "https://"))
	if err != nil || !ip.Addr().Is4() || !ip.Addr().IsPrivate() || ip.Port() != 6443 || b.Server != "https://"+ip.String() || b.Username == "" || b.UserUID == "" {
		return nil, ErrObservation
	}
	dir, err := openPrivate(filepath.Join(x.Name(), b.Attempt+".reader"))
	if err != nil || strings.HasPrefix(b.Username, "system:") {
		return nil, ErrObservation
	}
	defer func() { _ = dir.Close() }()
	ca, err := read(dir, "management.ca")
	if err != nil || u.Digest(ca) != b.CASHA256 {
		return nil, ErrObservation
	}
	cert, err := read(dir, "owner.crt")
	if err != nil {
		return nil, ErrObservation
	}
	key, err := read(dir, "owner.key")
	if err != nil {
		return nil, ErrObservation
	}
	defer clear(key)
	cfg := &rest.Config{Host: b.Server, Timeout: 10 * time.Second,
		TLSClientConfig: rest.TLSClientConfig{CAData: ca, CertData: cert, KeyData: key},
		Proxy:           http.ProxyURL(nil), WarningHandler: rest.NoWarnings{}}
	hc, err := rest.HTTPClientFor(cfg)
	if err != nil {
		return nil, ErrObservation
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	k, err := kubernetes.NewForConfigAndClient(cfg, hc)
	if err != nil {
		return nil, ErrObservation
	}
	who, err := k.AuthenticationV1().SelfSubjectReviews().Create(ctx, &auth.SelfSubjectReview{}, meta.CreateOptions{})
	if err != nil || who.Status.UserInfo.Username != b.Username || who.Status.UserInfo.UID != b.UserUID {
		return nil, ErrObservation
	}
	scheme := runtime.NewScheme()
	if infra.AddToScheme(scheme) != nil {
		return nil, ErrObservation
	}
	clientHTTP := *hc
	clientHTTP.Transport = singleSend{underlying: hc.Transport, key: b.Key}
	return client.New(cfg, client.Options{Scheme: scheme, HTTPClient: &clientHTTP})
}

type singleSend struct {
	underlying http.RoundTripper
	key        client.ObjectKey
}

func (s singleSend) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodGet {
		return s.underlying.RoundTrip(r)
	}
	base := "/apis/" + infra.SchemeGroupVersion.String() + "/namespaces/" + s.key.Namespace + "/zstackclusterrequests"
	allowed := r.Method == http.MethodPost && r.URL.Path == base ||
		(r.Method == http.MethodPatch || r.Method == http.MethodDelete) && r.URL.Path == base+"/"+s.key.Name
	sent, ok := r.Context().Value(sendKey{}).(*atomic.Bool)
	if !allowed || !ok || sent.Swap(true) {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, ErrUnconfirmed
	}
	return s.underlying.RoundTrip(r)
}

// Observation binds the observer's independently retained inventory to
// the request generation that was actually delivered.
type Observation struct {
	Attempt, Origin  string
	Actual           Milestone
	Server, CASHA256 string
	SystemUID        types.UID
}

func (c Command) start(ctx context.Context, s station, p u.Plan, id string) (Session, error) {
	var b Boot
	if receive(ctx, s.exchange, id+".boot.json", &b) != nil || b.Attempt != id || b.Plan != c.Previous.Plan || s.origin(b.Origin) != nil {
		return Session{}, ErrObservation
	}
	who, err := json.Marshal([]string{b.Username, b.UserUID})
	if err != nil || u.Digest(who) != p.Owner {
		return Session{}, ErrObservation
	}
	actor, err := b.actor(ctx, s.exchange)
	if err != nil {
		return Session{}, ErrObservation
	}
	var access Observation
	inspect := func(ctx context.Context, m Milestone) error {
		name := fmt.Sprintf("%s.%d.%t", id, m.Generation, m.Deleted)
		raw, err := json.Marshal(m)
		if err != nil || publish(s.exchange, name+".requested.json", raw) != nil {
			return ErrObservation
		}
		var proof Observation
		if receive(ctx, s.exchange, name+".observed.json", &proof) != nil || proof.Attempt != id || proof.Actual != m || s.origin(proof.Origin) != nil {
			return ErrObservation
		}
		if m.Workers == 2 && !m.Deleted {
			access = proof
		}
		return nil
	}
	audit := func(e RequestEvent) error { return encodeFile(s.exchange, id+"."+e.Action+".receipt.json", e) }
	return Session{Journey: Journey{Actor: actor, Key: b.Key, Spec: b.Spec, Inspect: inspect, Audit: audit}, Resolve: func(_ context.Context, m Milestone) (Access, error) {
		if access.Actual != m {
			return Access{}, ErrObservation
		}
		return Access{Project: p.Project, Server: access.Server, CASHA256: access.CASHA256, SystemUID: access.SystemUID, Owner: c.download(s.exchange, id, true), Foreign: c.download(s.exchange, id, false)}, nil
	}}, nil
}

func (c Command) readerOK() bool {
	if !filepath.IsAbs(c.Reader) || filepath.Clean(c.Reader) != c.Reader || !digest.MatchString(c.ReaderDigest) {
		return false
	}
	info, err := os.Lstat(c.Reader)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Mode().Perm()&0100 == 0 {
		return false
	}
	f, err := os.Open(c.Reader)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, 256<<20))
	return err == nil && n == info.Size() && fmt.Sprintf("sha256:%x", h.Sum(nil)) == c.ReaderDigest
}

type limited struct{ data bytes.Buffer }

func (b *limited) Bytes() []byte  { return b.data.Bytes() }
func (b *limited) Len() int       { return b.data.Len() }
func (b *limited) String() string { return b.data.String() }
func (b *limited) Write(p []byte) (int, error) {
	if b.Len()+len(p) > 1<<20 {
		return 0, ErrObservation
	}
	return b.data.Write(p)
}

func (c Command) download(x *os.Root, id string, owner bool) Download {
	return func(ctx context.Context, r delivery.AccessRequest, w io.Writer) error {
		if !c.readerOK() {
			return ErrObservation
		}
		role := "foreign"
		if owner {
			role = ownerRole
		}
		dir := filepath.Join(c.Exchange, id+".reader")
		root, err := openPrivate(dir)
		if err != nil {
			return ErrObservation
		}
		_ = root.Close()
		raw, err := json.Marshal(r)
		if err != nil {
			return ErrObservation
		}
		audit, err := x.OpenFile(id+"."+role+".audit", os.O_CREATE|os.O_EXCL|os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			return ErrObservation
		}
		var out, diagnostic limited
		defer func() { clear(out.Bytes()); clear(diagnostic.Bytes()) }()
		cmd := exec.CommandContext(ctx, c.Reader, dir, role)
		cmd.Env = []string{}
		cmd.Stdin, cmd.Stdout, cmd.Stderr, cmd.ExtraFiles = bytes.NewReader(raw), &out, &diagnostic, []*os.File{audit}
		exit := cmd.Run()
		syncErr := audit.Sync()
		info, statErr := audit.Stat()
		if audit.Close() != nil || syncErr != nil || statErr != nil || info.Size() == 0 || cmd.ProcessState == nil {
			return ErrObservation
		}
		if exit != nil {
			if cmd.ProcessState.ExitCode() == 3 && diagnostic.String() == "AccessDenied\n" && out.Len() == 0 {
				return delivery.ErrAccessDenied
			}
			return ErrObservation
		}
		if diagnostic.Len() != 0 || out.Len() == 0 || !owner {
			return ErrObservation
		}
		if n, err := w.Write(out.Bytes()); err != nil || n != out.Len() {
			return ErrObservation
		}
		return nil
	}
}
