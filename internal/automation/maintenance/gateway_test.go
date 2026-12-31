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

package maintenance

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"math/big"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	gw "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
)

func certificate(t *testing.T) (tls.Certificate, *x509.CertPool, string) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, roots, fmt.Sprintf("sha256:%x", sha256.Sum256(parsed.RawSubjectPublicKeyInfo))
}

// Exercise the actual mTLS gateway and single-use claims. Only the platform
// endpoint and the site authorization inputs are simulated.
func TestPowerGrants(t *testing.T) {
	for _, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
		t.Run(string(platform), func(t *testing.T) {
			f := setup(t, platform)
			w := f.permitValue.Window
			subject := w.Original.Subject
			scope := subject.Delivery.Create.Binding.Scope
			site := gw.Site{Scope: scope, AccountUUID: subject.Account, PrincipalUUID: id(70), AccountType: "SubUser"}
			if platform == c.ZSvirt {
				site.PrincipalUUID = subject.Account
				site.AccountType = "Normal"
			}
			grants := map[gw.Target]gw.Permit{}
			for _, action := range []gw.Action{gw.StopVM, gw.StartVM} {
				target := w.target(action)
				for range 2 {
					grant := gw.Authorization{Site: site, Target: target, ApprovalID: w.ApprovalID, ValidUntil: w.Closes, Capabilities: c.Allowed,
						Binding: webhook.SiteBinding{PolicyGeneration: 1, PolicyUID: guid(80), CredentialResourceVersion: "1", ConnectionID: scope.ConnectionID}}
					grants[target] = gw.Permit{Authorization: grant, PayloadSHA256: gw.Command{Target: target}.Digest(), NetworkID: subject.Delivery.NetworkID, ImageID: subject.Delivery.ImageID}
					target.Action, target.ReadOf = gw.ReadOriginal, action
				}
			}
			cert, roots, fingerprint := certificate(t)
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			handler, err := gw.OpenServer(site, fingerprint, dir, func(_ context.Context, target gw.Target) (gw.Permit, error) { return grants[target], nil },
				func(ctx context.Context, _ gw.Permit, cmd gw.Command, current func() bool) (gw.Result, error) {
					if !current() {
						return gw.Result{}, gw.ErrDenied
					}
					return f.dispatch(ctx, cmd)
				})
			if err != nil {
				t.Fatal(err)
			}
			defer handler.Close()
			server := httptest.NewUnstartedServer(handler)
			server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, MinVersion: tls.VersionTLS13}
			server.StartTLS()
			defer server.Close()
			ca := x509.NewCertPool()
			ca.AddCert(server.Certificate())
			service := gw.Service{URL: server.URL + "/issuer", Credential: cert, Roots: ca, ServerSPKI: sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)}
			store := gw.Store{API: f.api, Namespace: f.namespace}
			cl, err := gw.New(site, service, store, func(_ context.Context, target gw.Target) (gw.Authorization, error) {
				return grants[target].Authorization, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			f.execute = cl.Execute
			f.expect(t, Stopping, nil)
			f.expect(t, Starting, nil)
			f.expect(t, Checking, nil)
			if _, err = cl.Execute(t.Context(), gw.Command{Target: w.target(gw.StopVM)}); err == nil {
				t.Fatal("stop replay")
			}
			pending, err := store.Pending(t.Context(), site)
			if err != nil || len(pending) != 0 || f.stops != 1 || f.starts != 1 || f.reads != 2 {
				t.Fatal("lease or action count mismatch")
			}
		})
	}
}
