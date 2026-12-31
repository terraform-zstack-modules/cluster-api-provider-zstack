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
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"time"

	a "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/hostverify/pinned"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

func exchange(ctx context.Context, s Session) (Observation, error) {
	g := s.Grant
	subject := g.Target.Subject
	name := "node-" + g.Operation.Binding.VMUUID
	if len(s.Client.Certificate) == 0 || sha256.Sum256(s.Client.Certificate[0]) != g.ClientCertificate {
		return Observation{}, a.ErrGrant
	}
	tr, expires, err := pinned.New(name, s.Roots, g.ServerSPKI, s.Client, verifyServer(g, name))
	if err != nil {
		return Observation{}, a.ErrGuest
	}
	defer tr.CloseIdleConnections()
	now := time.Now().UTC()
	deadline := now.Add(wire.MaxAge)
	for _, end := range []time.Time{expires, g.ValidUntil} {
		if end.Before(deadline) {
			deadline = end
		}
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	var nonce [32]byte
	_, _ = rand.Read(nonce[:])
	ch := wire.Challenge{Version: wire.Version, Nonce: hex.EncodeToString(nonce[:]), IssuedAt: now, ValidUntil: deadline}
	raw, err := json.Marshal(ch)
	if err != nil {
		return Observation{}, a.ErrGuest
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+g.Endpoint.String()+"/capz.guest/v1", bytes.NewReader(raw))
	if err != nil {
		return Observation{}, a.ErrGuest
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	req.Close = true
	res, err := tr.RoundTrip(req)
	if err != nil {
		return Observation{}, a.ErrGuest
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK || res.TLS == nil || len(res.TLS.VerifiedChains) == 0 || res.Header.Get("Content-Type") != "application/json" || len(res.Header.Values("Content-Encoding")) != 0 {
		return Observation{}, a.ErrGuest
	}
	for _, cert := range res.TLS.VerifiedChains[0] {
		if cert.NotAfter.Before(deadline) {
			deadline = cert.NotAfter
		}
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, wire.MaxBytes+1))
	if err != nil {
		return Observation{}, a.ErrGuest
	}
	return observation(ctx, subject, ch, data, deadline)
}

func observation(ctx context.Context, subject a.Subject, ch wire.Challenge, data []byte, deadline time.Time) (Observation, error) {
	r, err := wire.ParseResponse(data)
	if err != nil || r.OriginalChannel == wire.Unknown {
		return Observation{}, a.ErrGuest
	}
	if r.Nonce != ch.Nonce {
		return Observation{}, a.ErrReplay
	}
	if r.BootID != subject.BootID {
		return Observation{}, a.ErrBinding
	}
	out := Observation{Outcome: r.Outcome, ObservedAt: r.ObservedAt, ValidUntil: deadline, Guest: vm.CopyReadable}
	if r.ObservedAt.Before(ch.IssuedAt) || !current(ctx, out) {
		return Observation{}, wire.ErrTime
	}
	if r.OriginalChannel == wire.Absent {
		out.Guest = vm.CopyUnreadable
	}
	return out, nil
}

func verifyServer(g Grant, name string) func(*x509.Certificate) error {
	subject := g.Target.Subject
	return func(leaf *x509.Certificate) error {
		if sha256.Sum256(leaf.Raw) != g.ServerCertificate || leaf.IsCA || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth ||
			len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != name || len(leaf.URIs) != 1 || leaf.URIs[0].String() != "urn:capz:node:"+string(subject.NodeUID) {
			return a.ErrGuest
		}
		return nil
	}
}
