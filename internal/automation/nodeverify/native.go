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

package nodeverify

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	auth "k8s.io/api/authentication/v1"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	strict "sigs.k8s.io/json"

	a "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
)

const (
	ObserverNamespace = "capz-observer"
	ObserverAccount   = "capz-observer"
	channelPath       = "/capz.guest/v1/"
)

// ObserverPod comes from protected workload inventory, never from a poll.
// The site owns the namespace, DaemonSet and its scheduling/admission policy.
type ObserverPod struct {
	Name, NodeName                string
	UID, AccountUID, DaemonSetUID types.UID
}

func (p ObserverPod) valid() bool {
	return p.Name != "" && p.NodeName != "" && p.UID != "" && p.AccountUID != "" && p.DaemonSetUID != ""
}

func (p ObserverPod) check(ctx context.Context, r client.Reader, n *core.Node, addresses []string) bool {
	var pod core.Pod
	var sa core.ServiceAccount
	if p.NodeName != n.Name || r.Get(ctx, client.ObjectKey{Namespace: ObserverNamespace, Name: p.Name}, &pod) != nil ||
		pod.UID != p.UID || pod.DeletionTimestamp != nil || pod.Spec.NodeName != n.Name ||
		pod.Spec.ServiceAccountName != ObserverAccount || pod.Status.Phase != core.PodRunning ||
		pod.Spec.AutomountServiceAccountToken == nil || *pod.Spec.AutomountServiceAccountToken ||
		pod.Status.HostIP == "" || !slices.Contains(addresses, pod.Status.HostIP) ||
		!slices.Contains(n.Status.Addresses, core.NodeAddress{Type: core.NodeInternalIP, Address: pod.Status.HostIP}) {
		return false
	}
	owner := meta.GetControllerOf(&pod)
	return owner != nil && owner.APIVersion == "apps/v1" && owner.Kind == "DaemonSet" && owner.UID == p.DaemonSetUID &&
		r.Get(ctx, client.ObjectKey{Namespace: ObserverNamespace, Name: ObserverAccount}, &sa) == nil &&
		sa.UID == p.AccountUID && sa.DeletionTimestamp == nil
}

// Audience is scoped to one enrolled workload cluster, not the Kubernetes API.
func Audience(system types.UID) string { return "capz.guest/v1/" + string(system) }

type reviewer interface {
	Create(context.Context, client.Object, ...client.CreateOption) error
}

// Only inspect time and audience claims after the API authenticated this exact
// token. Never use unsigned JWT fields as identity or log a TokenReview error.
func tokenExpiry(token, audience string) (time.Time, bool) {
	var claims struct {
		Issued   int64    `json:"iat"`
		Expiry   int64    `json:"exp"`
		Audience []string `json:"aud"`
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return time.Time{}, false
	}
	body, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, false
	}
	defer clear(body)
	violations, err := strict.UnmarshalStrict(body, &claims, strict.DisallowDuplicateFields)
	now := time.Now().Unix()
	return time.Unix(claims.Expiry, 0), err == nil && len(violations) == 0 && slices.Equal(claims.Audience, []string{audience}) &&
		claims.Issued > 0 && claims.Issued <= now && claims.Expiry > now && claims.Expiry-claims.Issued <= 600
}

func authenticate(ctx context.Context, api reviewer, g Grant, token string) (string, time.Time, bool) {
	aud := Audience(g.SystemUID)
	tr := &auth.TokenReview{Spec: auth.TokenReviewSpec{Token: token, Audiences: []string{aud}}}
	err := api.Create(ctx, tr)
	tr.Spec.Token = ""
	status := tr.Status
	u := status.User
	p := g.Observer
	if err != nil || ctx.Err() != nil || !status.Authenticated || status.Error != "" || !slices.Equal(status.Audiences, []string{aud}) ||
		u.Username != "system:serviceaccount:"+ObserverNamespace+":"+ObserverAccount || u.UID != string(p.AccountUID) {
		return "", time.Time{}, false
	}
	const prefix = "authentication.kubernetes.io/"
	for k, value := range map[string]string{"pod-name": p.Name, "pod-uid": string(p.UID), "node-name": p.NodeName, "node-uid": string(g.Target.Subject.NodeUID)} {
		if !slices.Equal([]string(u.Extra[prefix+k]), []string{value}) {
			return "", time.Time{}, false
		}
	}
	ids := u.Extra[prefix+"credential-id"]
	if len(ids) != 1 || !strings.HasPrefix(ids[0], "JTI=") || len(ids[0]) <= 4 {
		return "", time.Time{}, false
	}
	expiry, ok := tokenExpiry(token, aud)
	return ids[0], expiry, ok
}

// Channel belongs to a single workload cluster. Serve directly over TLS 1.3.
// No credential, response or pending challenge is persisted.
type Channel struct {
	// Execute selects the protected workload API transport exclusively.
	// HTTP clients cannot submit replies to a Kubernetes-exec channel.
	Execute   WorkloadExec
	SystemUID types.UID
	pending   sync.Map
}
type pending struct {
	mu         sync.Mutex
	ctx        context.Context
	api        reviewer
	grant      Grant
	ch         wire.Challenge
	credential string
	binding    []byte
	answer     chan Observation
	done       bool
}

func (ch *Channel) exchange(ctx context.Context, s Session) (Observation, error) {
	g := s.Grant
	api, ok := s.Workload.(reviewer)
	if !ok || ch.SystemUID != g.SystemUID {
		return Observation{}, a.ErrGrant
	}
	deadline, ok := ctx.Deadline()
	if !ok || !time.Now().Before(deadline) {
		return Observation{}, a.ErrGrant
	}
	var nonce [32]byte
	_, _ = rand.Read(nonce[:])
	p := &pending{ctx: ctx, api: api, grant: g, answer: make(chan Observation, 1),
		ch: wire.Challenge{Version: wire.Version, Nonce: hex.EncodeToString(nonce[:]), IssuedAt: time.Now().UTC(), ValidUntil: deadline.UTC()}}
	if ch.Execute != nil {
		// The RPC stays bounded by ctx. The original signed-in Pod is
		// rechecked on both sides of the exchange. Its token expiry can
		// only shorten the grant-bounded challenge before delivery.
		p.ch.ValidUntil = p.ch.IssuedAt.Add(wire.MaxAge)
		if g.ValidUntil.Before(p.ch.ValidUntil) {
			p.ch.ValidUntil = g.ValidUntil.UTC()
		}
		return ch.direct(ctx, p)
	}
	key := string(g.Observer.UID)
	if _, exists := ch.pending.LoadOrStore(key, p); exists {
		return Observation{}, a.ErrBusy
	}
	defer func() {
		ch.pending.CompareAndDelete(key, p)
		p.mu.Lock()
		p.done = true
		clear(p.binding)
		p.mu.Unlock()
	}()
	select {
	case <-ctx.Done():
		return Observation{}, a.ErrGuest
	case out := <-p.answer:
		return out, nil
	}
}

// The untrusted URL selects a pending operation only. Both legs require the
// same live Pod-bound token. The response cannot supply any enrollment data.
func (ch *Channel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if ch.Execute != nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	key, ok := strings.CutPrefix(r.RequestURI, channelPath)
	headers := r.Header.Values("Authorization")
	poll := r.Method == http.MethodGet && r.ContentLength == 0
	reply := r.Method == http.MethodPost && r.ContentLength > 0 && r.ContentLength <= wire.MaxBytes &&
		len(r.Header.Values("Content-Type")) == 1 && r.Header.Get("Content-Type") == "application/json"
	if !ok || r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || r.TLS.DidResume || len(headers) != 1 || len(headers[0]) > 16384 ||
		!strings.HasPrefix(headers[0], "Bearer ") || len(r.Header.Values("Content-Encoding")) != 0 ||
		!poll && !reply {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	raw, exists := ch.pending.Load(key)
	if !exists {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	var data []byte
	if r.Method == http.MethodPost {
		var err error
		data, err = io.ReadAll(io.LimitReader(r.Body, wire.MaxBytes+1))
		if err != nil || int64(len(data)) != r.ContentLength {
			w.WriteHeader(http.StatusForbidden)
			return
		}
	}
	p := raw.(*pending)
	response, status := p.accept(r, strings.TrimPrefix(headers[0], "Bearer "), data)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if response != nil {
		_, _ = w.Write(response)
	}
}

func (p *pending) accept(r *http.Request, token string, data []byte) ([]byte, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.done || p.ctx.Err() != nil || (p.credential == "") != (r.Method == http.MethodGet) {
		return nil, http.StatusForbidden
	}
	// TokenReview authenticates the Pod. Bind the response to the same
	// end-to-end TLS connection that received this one-time challenge.
	binding, err := r.TLS.ExportKeyingMaterial("EXPORTER-capz.guest.v1", []byte(p.ch.Nonce), 32)
	if err != nil || r.Method == http.MethodPost && subtle.ConstantTimeCompare(binding, p.binding) != 1 {
		return nil, http.StatusForbidden
	}
	ctx, cancel := context.WithTimeout(p.ctx, 3*time.Second)
	defer cancel()
	id, end, ok := authenticate(ctx, p.api, p.grant, token)
	if !ok || r.Context().Err() != nil {
		return nil, http.StatusForbidden
	}
	if r.Method == http.MethodGet {
		if end.Before(p.ch.ValidUntil) {
			p.ch.ValidUntil = end.UTC()
		}
		p.credential = id
		p.binding = binding
		raw, err := json.Marshal(p.ch)
		if err != nil {
			return nil, http.StatusForbidden
		}
		return raw, http.StatusOK
	}
	if id != p.credential || end.Before(p.ch.ValidUntil) {
		return nil, http.StatusForbidden
	}
	out, err := observation(ctx, p.grant.Target.Subject, p.ch, data, p.ch.ValidUntil)
	if err != nil {
		return nil, http.StatusForbidden
	}
	p.done = true
	p.answer <- out
	return nil, http.StatusNoContent
}

// WorkloadExec allows only the two fixed operations in separately mounted
// containers. Both are authenticated by the same pinned workload API.
type WorkloadExec interface {
	Projection(context.Context, ObserverPod) ([]byte, error)
	Observe(context.Context, ObserverPod, []byte) ([]byte, error)
}

const deliveryMargin = 2 * time.Second

func waitForObservation(ctx context.Context, observed, deadline time.Time) bool {
	now := time.Now()
	delay := observed.Sub(now)
	if ctx.Err() != nil || !now.Before(deadline) || !observed.Before(deadline) || delay > deliveryMargin {
		return false
	}
	if delay <= 0 {
		return true
	}
	select {
	case <-ctx.Done():
		return false
	case <-time.After(delay):
		return time.Now().Before(deadline)
	}
}

func (ch *Channel) direct(ctx context.Context, p *pending) (Observation, error) {
	deny := func() (Observation, error) { return Observation{}, a.ErrGuest }
	pod := p.grant.Observer
	raw, err := ch.Execute.Projection(ctx, pod)
	defer clear(raw)
	if err != nil || len(raw) == 0 || len(raw) > 8192 {
		return deny()
	}
	id, expiry, ok := authenticate(ctx, p.api, p.grant, string(raw))
	if !ok {
		return deny()
	}
	if expiry.Before(p.ch.ValidUntil) {
		p.ch.ValidUntil = expiry.UTC()
	}
	b, err := json.Marshal(p.ch)
	if err != nil {
		return deny()
	}
	// Allow normal delivery jitter without accepting a future observation.
	select {
	case <-ctx.Done():
		return deny()
	case <-time.After(deliveryMargin):
	}
	if !time.Now().Before(p.ch.ValidUntil) {
		return deny()
	}
	answer, err := ch.Execute.Observe(ctx, pod, b)
	defer clear(answer)
	if err != nil || len(answer) > wire.MaxBytes {
		return deny()
	}
	r, err := wire.ParseResponse(answer)
	if err != nil || r.Nonce != p.ch.Nonce || r.BootID != p.grant.Target.Subject.BootID || !waitForObservation(ctx, r.ObservedAt, p.ch.ValidUntil) {
		return deny()
	}
	next, end, ok := authenticate(ctx, p.api, p.grant, string(raw))
	if !ok || id != next || end != expiry {
		return deny()
	}
	return observation(ctx, p.grant.Target.Subject, p.ch, answer, p.ch.ValidUntil)
}

// FreshLease checks liveness on the same terms for evidence issuance and
// subsequent readbacks. It does not establish ownership or grant authority.
func FreshLease(ctx context.Context, r client.Reader, n *core.Node) bool {
	return r != nil && n != nil && n.UID != "" && n.Name != "" && n.DeletionTimestamp == nil && fresh(ctx, r, n)
}
