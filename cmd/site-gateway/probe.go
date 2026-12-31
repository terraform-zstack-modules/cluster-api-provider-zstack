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
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

type probeConfig struct {
	URL, ServerSPKI, JournalNamespace string
	Command                           gateway.Command
}

// Run only with the caller's independent service account. No platform Secret
// access is needed. Recovery is explicit and requires exclusive leadership.
func (p *probeConfig) run(platform gateway.Platform, api client.Client,
	roots *x509.CertPool, pair tls.Certificate) error {
	defer clear(p.Command.Bootstrap)
	if len(os.Args) != 2 {
		return gateway.ErrDenied
	}
	mode := os.Args[1]
	if mode != "probe" && mode != "execute" && mode != "recover" ||
		mode == "probe" && p.Command.Target.Action != gateway.ResolveCatalog {
		return gateway.ErrDenied
	}
	pin, err := hex.DecodeString(strings.TrimPrefix(p.ServerSPKI, "sha256:"))
	if err != nil || len(pin) != 32 || p.JournalNamespace == platform.Access.Registration.Credential.Namespace {
		return gateway.ErrDenied
	}
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Second)
	defer cancel()
	store := gateway.Store{API: api, Namespace: p.JournalNamespace}
	svc := gateway.Service{URL: p.URL, ServerSPKI: [32]byte(pin), Roots: roots, Credential: pair}
	cl, err := gateway.New(platform.Site, svc, store, platform.CallerApproval)
	if err != nil {
		return err
	}
	pending, err := store.Pending(ctx, platform.Site)
	if err != nil {
		return err
	}
	if mode == "recover" {
		for _, ref := range pending {
			if cl.Recover(ctx, ref) != nil {
				return gateway.ErrRevocation
			}
		}
		return nil
	}
	if len(pending) != 0 {
		return gateway.ErrRevocation
	}
	out, err := cl.Execute(ctx, p.Command)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(os.Stdout, "outcome=%d reason=%d copy=%d\n", out.Outcome, out.Reason, out.PlatformCopy)
	if err != nil || out.Outcome != c.Completed {
		return gateway.ErrUncertain
	}
	return nil
}
