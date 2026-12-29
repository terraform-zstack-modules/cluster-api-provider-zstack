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
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	auth "k8s.io/api/authentication/v1"
	core "k8s.io/api/core/v1"
	rbac "k8s.io/api/rbac/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

func TestNativeAPI(t *testing.T) {
	for _, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
		t.Run(string(platform), func(t *testing.T) {
			env, api, scheme := workloadAPI(t)
			f := setup(t, platform, "native", api)
			node := "node-" + f.grant.Operation.Binding.VMUUID
			r := restricted(t, env, api, scheme, node)
			ctx := t.Context()
			must(t, api.Create(ctx, &core.Namespace{ObjectMeta: meta.ObjectMeta{Name: ObserverNamespace}}))
			sa := &core.ServiceAccount{ObjectMeta: meta.ObjectMeta{Namespace: ObserverNamespace, Name: ObserverAccount}}
			must(t, api.Create(ctx, sa))
			owner := true
			pod := &core.Pod{ObjectMeta: meta.ObjectMeta{Name: "observer-one", Namespace: ObserverNamespace, OwnerReferences: []meta.OwnerReference{{APIVersion: "apps/v1", Kind: "DaemonSet", Name: "observer", UID: "ds", Controller: &owner}}},
				Spec: core.PodSpec{NodeName: node, ServiceAccountName: sa.Name, AutomountServiceAccountToken: new(bool), Containers: []core.Container{{Name: "observer", Image: "example.invalid/observer:fixture"}}}}
			must(t, api.Create(ctx, pod))
			pod.Status.Phase = core.PodRunning
			pod.Status.HostIP = nodeLoopback
			must(t, api.Status().Update(ctx, pod))
			obj := meta.ObjectMeta{Name: "observer-access", Namespace: ObserverNamespace}
			must(t, api.Create(ctx, &rbac.Role{ObjectMeta: obj, Rules: []rbac.PolicyRule{
				{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{getVerb}, ResourceNames: []string{pod.Name}},
				{APIGroups: []string{""}, Resources: []string{"serviceaccounts"}, Verbs: []string{getVerb}, ResourceNames: []string{sa.Name}},
			}}))
			must(t, api.Create(ctx, &rbac.RoleBinding{ObjectMeta: obj, RoleRef: rbac.RoleRef{APIGroup: rbac.GroupName, Kind: "Role", Name: obj.Name}, Subjects: []rbac.Subject{{Kind: "User", APIGroup: rbac.GroupName, Name: "observation-reader"}}}))
			must(t, wait.PollUntilContextTimeout(ctx, 50*time.Millisecond, 5*time.Second, true, func(ctx context.Context) (bool, error) {
				return r.Get(ctx, client.ObjectKeyFromObject(pod), &core.Pod{}) == nil, nil
			}))
			f.grant.Mode = Registered
			f.grant.Observer = ObserverPod{Name: pod.Name, UID: pod.UID, NodeName: node, AccountUID: sa.UID, DaemonSetUID: "ds"}
			f.session.Grant = f.grant
			f.session.Workload = r
			f.site.Mode = Registered
			channel := &Channel{SystemUID: f.grant.SystemUID}
			f.site.Channel = channel
			token := func(aud string, seconds int64) string {
				req := &auth.TokenRequest{Spec: auth.TokenRequestSpec{Audiences: []string{aud}, ExpirationSeconds: &seconds, BoundObjectRef: &auth.BoundObjectReference{Kind: "Pod", APIVersion: "v1", Name: pod.Name, UID: pod.UID}}}
				must(t, api.SubResource("token").Create(ctx, sa, req))
				return req.Status.Token
			}
			audience := Audience(f.grant.SystemUID)
			good, rotated, wrong, long := token(audience, 600), token(audience, 600), token("other", 600), token(audience, 1800)
			if _, _, ok := authenticate(ctx, r, f.grant, good); !ok {
				t.Fatal("bound token not accepted")
			}
			if _, _, ok := authenticate(ctx, r, f.grant, long); ok {
				t.Fatal("long lived token accepted")
			}
			foreign := f.grant
			foreign.Observer.UID = "foreign"
			if _, _, ok := authenticate(ctx, r, foreign, good); ok {
				t.Fatal("other pod accepted")
			}
			verifyExecution(t, Session{Grant: f.grant, Workload: r}, good, wrong)
			srv := httptest.NewUnstartedServer(channel)
			srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
			srv.StartTLS()
			defer srv.Close()
			httpClient := srv.Client()
			call := func(method, credential string, body []byte, want int) []byte {
				req, err := http.NewRequestWithContext(ctx, method, srv.URL+channelPath+string(pod.UID), bytes.NewReader(body))
				must(t, err)
				req.Header.Set("Authorization", "Bearer "+credential)
				req.Header.Set("Content-Type", "application/json")
				resp, err := httpClient.Do(req)
				must(t, err)
				defer func() { _ = resp.Body.Close() }()
				data, err := io.ReadAll(io.LimitReader(resp.Body, wire.MaxBytes+1))
				must(t, err)
				if bytes.Contains(data, []byte(credential)) {
					t.Fatal("credential echoed")
				}
				if resp.StatusCode != want {
					t.Fatalf("unexpected status %d; wanted %d", resp.StatusCode, want)
				}
				return data
			}
			cl, err := New(f.site)
			must(t, err)
			cl.platform = func(*identity.Pool) platformReader { return f }
			start := func() <-chan Observation {
				result := make(chan Observation, 1)
				go func() { out, _ := cl.Collect(ctx, f.grant.Target); result <- out }()
				must(t, wait.PollUntilContextTimeout(ctx, 10*time.Millisecond, 4*time.Second, true, func(context.Context) (bool, error) {
					_, ok := channel.pending.Load(string(pod.UID))
					return ok, nil
				}))
				return result
			}
			result := start()
			call("GET", wrong, nil, 403)
			raw := call("GET", good, nil, 200)
			call("GET", good, nil, 403)
			challenge, err := wire.ParseChallenge(raw, time.Now())
			must(t, err)
			answer := func(bootID, nonce string) []byte {
				data, err := json.Marshal(wire.Response{Version: wire.Version, BootID: bootID, Nonce: nonce, ObservedAt: time.Now().UTC(), Outcome: wire.Consumed, OriginalChannel: wire.Absent})
				must(t, err)
				return data
			}
			httpClient = &http.Client{Transport: srv.Client().Transport.(*http.Transport).Clone()}
			call("POST", good, answer(boot, challenge.Nonce), 403)
			httpClient.CloseIdleConnections()
			httpClient = srv.Client()
			call("POST", rotated, answer(boot, challenge.Nonce), 403)
			call("POST", good, answer(otherBoot, challenge.Nonce), 403)
			previous := answer(boot, challenge.Nonce)
			call("POST", good, previous, 204)
			out := <-result
			if out.Mode != Registered || out.Guest != vm.CopyUnreadable || out.Platform != vm.CopyReadable || f.lookups != 2 || f.closed != 1 {
				t.Fatal("native verification")
			}
			audit, err := json.Marshal(f.events)
			must(t, err)
			if bytes.Contains(audit, []byte(good)) || bytes.Contains(audit, []byte(challenge.Nonce)) ||
				!bytes.Contains(audit, []byte(out.AuditID)) || out.AuditID == "" {
				t.Fatal("missing audit correlation or leaked challenge")
			}
			call("POST", good, previous, 404)
			result = start()
			raw = call("GET", good, nil, 200)
			challenge, err = wire.ParseChallenge(raw, time.Now())
			must(t, err)
			call("POST", good, previous, 403)
			must(t, api.Delete(ctx, pod))
			// Deleting a bound object can have an authenticator grace period.
			// Even if TokenReview still allows the token, inventory must deny it.
			var bound core.Node
			must(t, api.Get(ctx, client.ObjectKey{Name: node}, &bound))
			if f.grant.Observer.check(ctx, r, &bound, []string{nodeLoopback}) {
				t.Fatal("pod deletion")
			}
			if _, _, ok := authenticate(ctx, r, f.grant, good); ok {
				call("POST", good, answer(boot, challenge.Nonce), 204)
			}
			if out = <-result; out != (Observation{}) || f.closed != 2 {
				t.Fatal("revoked binding produced proof")
			}
		})
	}
}

type execAPIFixture struct {
	token  string
	replay []byte
}

func (e *execAPIFixture) Projection(context.Context, ObserverPod) ([]byte, error) {
	return []byte(e.token), nil
}
func (e *execAPIFixture) Observe(_ context.Context, _ ObserverPod, b []byte) ([]byte, error) {
	if e.replay != nil {
		return bytes.Clone(e.replay), nil
	}
	ch, err := wire.ParseChallenge(b, time.Now())
	if err != nil {
		return nil, err
	}
	out, err := json.Marshal(wire.Response{Version: wire.Version, Nonce: ch.Nonce, BootID: boot, ObservedAt: time.Now().UTC(), Outcome: wire.Consumed, OriginalChannel: wire.Absent})
	e.replay = bytes.Clone(out)
	return out, err
}

func verifyExecution(t *testing.T, s Session, good, wrong string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	s.Grant.ValidUntil = time.Now().Add(time.Minute)
	e := &execAPIFixture{token: wrong}
	channel := Channel{SystemUID: s.Grant.SystemUID, Execute: e}
	if _, err := channel.exchange(ctx, s); err == nil || e.replay != nil {
		t.Fatal("foreign audience passed")
	}
	e.token = good
	out, err := channel.exchange(ctx, s)
	if err != nil || out.Guest != vm.CopyUnreadable {
		t.Fatal("authenticated execution failed")
	}
	if !out.ValidUntil.Equal(s.Grant.ValidUntil) || out.ValidUntil.Sub(out.ObservedAt) > wire.MaxAge {
		t.Fatal("observation must respect grant expiry independently of RPC timeout")
	}
	if _, err = channel.exchange(ctx, s); err == nil {
		t.Fatal("replayed response accepted")
	}
}

func TestObservationTiming(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	now := time.Now()
	if !waitForObservation(ctx, now.Add(3*time.Millisecond), now.Add(time.Second)) || time.Now().Before(now.Add(3*time.Millisecond)) {
		t.Fatal("accepted too early")
	}
	if waitForObservation(ctx, now.Add(3*time.Second), now.Add(4*time.Second)) || waitForObservation(ctx, now, now) {
		t.Fatal("exceeded original time limits")
	}
	cancel()
	if waitForObservation(ctx, now, now.Add(time.Second)) {
		t.Fatal("cancelled")
	}
}

func TestRetirementHookReadOnly(t *testing.T) {
	f := setup(t, c.Cloud, "native", nil)
	g := f.grant
	g.Mode = Registered
	g.Observer = ObserverPod{Name: "receipt", NodeName: "node-" + g.Operation.Binding.VMUUID, UID: "pod", AccountUID: "account", DaemonSetUID: "ds"}
	ctx := t.Context()
	api := f.session.Workload.(client.Client)
	sa := &core.ServiceAccount{ObjectMeta: meta.ObjectMeta{Name: ObserverAccount, UID: g.Observer.AccountUID, Namespace: ObserverNamespace}}
	pod := &core.Pod{ObjectMeta: meta.ObjectMeta{Name: g.Observer.Name, Namespace: ObserverNamespace, UID: g.Observer.UID, OwnerReferences: []meta.OwnerReference{{APIVersion: "apps/v1", Kind: "DaemonSet", UID: g.Observer.DaemonSetUID, Controller: new(true)}}}, Spec: core.PodSpec{NodeName: g.Observer.NodeName, ServiceAccountName: ObserverAccount, AutomountServiceAccountToken: new(bool)}}
	must(t, api.Create(ctx, sa))
	must(t, api.Create(ctx, pod))
	pod.Status.Phase = core.PodRunning
	pod.Status.HostIP = nodeLoopback
	must(t, api.Status().Update(ctx, pod))
	mgmt := f.site.Bindings.Reader.(client.Client)
	var m capi.Machine
	var machines capi.MachineList
	must(t, mgmt.List(ctx, &machines, client.InNamespace(testTenant)))
	if len(machines.Items) != 1 {
		t.Fatal("ambiguous Worker")
	}
	key := client.ObjectKeyFromObject(&machines.Items[0])
	must(t, mgmt.Get(ctx, key, &m))
	m.Finalizers = []string{capi.MachineFinalizer}
	m.Annotations = map[string]string{identity.RetirementHook: string(m.UID)}
	must(t, mgmt.Update(ctx, &m))
	cl := &Client{site: f.site}
	session := Session{Grant: g, Workload: api}
	session.Grant.RetiringWorker = true
	if cl.verify(ctx, session, f) == nil {
		t.Fatal("pre-collection before CAPI selection")
	}
	must(t, mgmt.Delete(ctx, &m))
	must(t, cl.verify(ctx, session, f))
	session.Grant.RetiringWorker = false
	if cl.verify(ctx, session, f) == nil {
		t.Fatal("regular observation permitted during termination")
	}
	session.Grant.RetiringWorker = true
	must(t, mgmt.Get(ctx, key, &m))
	delete(m.Annotations, identity.RetirementHook)
	must(t, mgmt.Update(ctx, &m))
	if cl.verify(ctx, session, f) == nil {
		t.Fatal("collected after hook release")
	}
}
