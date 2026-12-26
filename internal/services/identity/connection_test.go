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

package identity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

const (
	marker        = "SYNTHETIC_CREDENTIAL_CANARY"
	credentialKey = "credentials"
	bundleKey     = "ca.crt"
)

type secretReader struct {
	client.Reader
	objects map[types.NamespacedName]*corev1.Secret
	reads   int
}

func (s *secretReader) Get(_ context.Context, key client.ObjectKey, obj client.Object, _ ...client.GetOption) error {
	s.reads++
	secret := s.objects[key]
	if secret == nil {
		return errors.New(marker)
	}
	secret.DeepCopyInto(obj.(*corev1.Secret))
	return nil
}

func testSecret(key types.NamespacedName, field string, data []byte) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name, UID: types.UID(key.Name), ResourceVersion: "v1"},
		Data:       map[string][]byte{field: data},
	}
}

type testSource struct {
	reader *secretReader
	reg    Registration
	req    Request
	caps   contracts.Capabilities
}

func source(t *testing.T, platform contracts.Platform) *testSource {
	t.Helper()
	var sample struct {
		Profiles map[contracts.Platform]struct {
			Namespace, Tenant, ConnectionSecret, ConnectionID, Project, CARef, Endpoint, Network string
			Grant                                                                                []contracts.Permission
			VersionVerified                                                                      bool
		}
	}
	data, err := os.ReadFile("../../../test/fixtures/connection/policy.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &sample); err != nil {
		t.Fatal(err)
	}
	p := sample.Profiles[platform]
	scope := contracts.Scope{Platform: platform, Namespace: p.Namespace, Project: p.Project, ConnectionID: p.ConnectionID}
	cred := types.NamespacedName{Name: p.ConnectionSecret, Namespace: p.Namespace}
	ca := types.NamespacedName{Name: p.CARef, Namespace: p.Namespace}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, root, root, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	caps := contracts.Capabilities{
		Scope: scope, NetworkID: p.Network, Network: contracts.Allowed, BootstrapDelivery: contracts.Allowed,
		Permissions: map[contracts.Permission]contracts.Decision{}, MaxBootstrapBytes: 1024,
	}
	for _, grant := range p.Grant {
		caps.Permissions[grant] = contracts.Allowed
	}
	return &testSource{
		reg:  Registration{Tenant: p.Tenant, Scope: scope, Endpoint: p.Endpoint, Credential: cred, CA: ca, VersionVerified: p.VersionVerified},
		req:  Request{Namespace: p.Namespace, Platform: platform, Project: p.Project, NetworkID: p.Network, ConnectionSecret: cred, Bound: &scope},
		caps: caps,
		reader: &secretReader{objects: map[types.NamespacedName]*corev1.Secret{
			cred: testSecret(cred, credentialKey, []byte(marker)),
			ca:   testSecret(ca, bundleKey, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		}},
	}
}

func certificate(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

func (s *testSource) authorize(context.Context, Request) (Registration, error) { return s.reg, nil }

func TestDeniedBeforeReadingSecrets(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*testSource)
		want   error
	}{
		{"foreign credentials", func(s *testSource) { s.req.ConnectionSecret.Namespace = "foreign" }, ErrAccessDenied},
		{"foreign CA", func(s *testSource) { s.reg.CA.Namespace = "foreign" }, ErrAccessDenied},
		{"other secret", func(s *testSource) { s.req.ConnectionSecret.Name = "other" }, ErrAccessDenied},
		{"cross project", func(s *testSource) { s.req.Project = "other" }, ErrBindingImmutable},
		{"other backend", func(s *testSource) { s.req.Platform = contracts.ZSvirt }, ErrBindingImmutable},
		{"re-registration", func(s *testSource) { s.reg.Scope.ConnectionID = "new-registration" }, ErrBindingImmutable},
		{"unknown release", func(s *testSource) { s.reg.VersionVerified = false }, ErrVersionUnverified},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := source(t, contracts.Cloud)
			tc.change(s)
			pool, err := NewPool(s.reader, s.authorize, unexpectedLogin(t), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			if got := pool.WithSession(t.Context(), s.req, nil); got != tc.want || s.reader.reads != 0 {
				t.Fatalf("%v, reads=%d", got, s.reader.reads)
			}
		})
	}
}

func unexpectedLogin(t *testing.T) Open {
	return func(context.Context, Registration, *http.Client, Credentials) (Session, error) {
		t.Fatal("unexpected login")
		return nil, nil
	}
}

func TestAuthorizationAndSecretErrorsAreRedacted(t *testing.T) {
	s := source(t, contracts.Cloud)
	deny := func(context.Context, Request) (Registration, error) { return Registration{}, errors.New(marker) }
	p, err := NewPool(s.reader, deny, unexpectedLogin(t), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.WithSession(t.Context(), s.req, nil); got != ErrAccessDenied || s.reader.reads != 0 {
		t.Fatal(got)
	}
	p.authorize = s.authorize
	delete(s.reader.objects, s.reg.Credential)
	if got := p.WithSession(t.Context(), s.req, nil); got != ErrSecretUnavailable {
		t.Fatal(got)
	}

	creds := Credentials{data: []byte(marker)}
	out, err := json.Marshal(creds)
	if err != nil || string(out) != "{}" || strings.Contains(fmt.Sprintf("%v %+v %#v", creds, creds, creds), marker) {
		t.Fatal("credential leaked")
	}
	if loginFailure(errors.New(marker)) != ErrLoginFailed {
		t.Fatal("raw login error escaped")
	}
}

func TestHTTPOriginAndTLS(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/unexpected", http.StatusFound)
		}
	}))
	defer srv.Close()
	ca := certificate(srv.Certificate())
	for _, endpoint := range []string{"http://example.invalid", "https://user@example.invalid", "https://example.invalid/?token=secret"} {
		if _, err := newHTTPClient(endpoint, ca, time.Second); err != ErrTargetDenied {
			t.Fatalf("unexpected target result: %v", err)
		}
	}
	if _, err := newHTTPClient(srv.URL, []byte("malformed"), time.Second); err != ErrTLSUntrusted {
		t.Fatal(err)
	}
	hc, err := newHTTPClient(srv.URL, ca, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer hc.CloseIdleConnections()
	get := func(url string) error {
		req, e := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
		if e != nil {
			t.Fatal(e)
		}
		resp, e := hc.Do(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		return e
	}
	if err = get(srv.URL); err != nil {
		t.Fatal(err)
	}
	if err = get(srv.URL + "/redirect"); loginFailure(err) != ErrTargetDenied {
		t.Fatal(err)
	}
	if err = get("https://other.invalid"); loginFailure(err) != ErrTargetDenied {
		t.Fatal(err)
	}
	if calls.Load() != 2 {
		t.Fatalf("unexpected dispatch count: %d", calls.Load())
	}
}

func TestWrongCABlocksLogin(t *testing.T) {
	s := source(t, contracts.Cloud)
	var requests atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	defer srv.Close()
	s.reg.Endpoint = srv.URL
	login := func(ctx context.Context, reg Registration, hc *http.Client, creds Credentials) (Session, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, reg.Endpoint, bytes.NewReader(creds.Bytes()))
		if err != nil {
			return nil, err
		}
		resp, err := hc.Do(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		return nil, err
	}
	p, err := NewPool(s.reader, s.authorize, login, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.WithSession(t.Context(), s.req, nil); got != ErrTLSUntrusted || requests.Load() != 0 {
		t.Fatalf("TLS mismatch produced %v and %d requests", got, requests.Load())
	}
}
