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
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/zstack"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/zsvirt"
)

func fingerprint(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic("invalid evidence type")
	}
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

type verifier struct {
	ready    func(context.Context, cloud.Target, string) c.Reason
	tls      *tls.Config
	uid      string
	clientID string
}

func (cfg *config) verifier() *verifier {
	roots := x509.NewCertPool()
	cert, err := tls.X509KeyPair([]byte(cfg.Cert), []byte(cfg.Key))
	if err != nil || !roots.AppendCertsFromPEM([]byte(cfg.CA)) || cfg.NamespaceUID == "" {
		return nil
	}
	target := cfg.Grant.Target
	health := zstack.HTTPSHealth
	if target.Key.Scope.Platform == c.ZSvirt {
		health = zsvirt.HTTPSHealth
	}
	return &verifier{ready: health(roots, cert), tls: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{cert},
		ServerName: target.Address, MinVersion: tls.VersionTLS12}, uid: cfg.NamespaceUID,
		clientID: fingerprint([]string{target.Address, cfg.CA, cfg.Cert, cfg.NamespaceUID})}
}

// Inspect the authenticated API through a fresh connection, verifying both
// the frontend IP SAN and the pre-registered workload kube-system UID.
func (v *verifier) check(ctx context.Context, t cloud.Target, ip string) c.Reason {
	if t.Address != v.tls.ServerName || t.Port != 6443 {
		return c.ScopeMismatch
	}
	if r := v.ready(ctx, t, ip); r != c.NoFailure {
		return r
	}
	return v.authenticated(ctx, t, net.JoinHostPort(ip, "6443"))
}
func (v *verifier) authenticated(ctx context.Context, t cloud.Target, destination string) c.Reason {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tr := &http.Transport{TLSClientConfig: v.tls, DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", destination)
		}}
	url := "https://" + t.Address + ":6443/api/v1/namespaces/kube-system"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return c.InvalidRequest
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return c.TransportFailure
	}
	defer func() { _ = resp.Body.Close() }()
	var ns struct{ Metadata struct{ Name, UID string } }
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || resp.StatusCode != http.StatusOK || json.Unmarshal(data, &ns) != nil ||
		ns.Metadata.Name != "kube-system" || ns.Metadata.UID != v.uid {
		return c.InvalidResponse
	}
	return c.NoFailure
}

type sample struct {
	Start, End time.Time
	Result     c.Reason
}

// Timeline bounds are observations, not a claim of continuous availability.
type timeline struct {
	Samples []sample
	Gaps    [][2]time.Time
}

func (log *timeline) append(s sample) {
	n := len(log.Samples)
	if n > 0 && s.Result == c.NoFailure && log.Samples[n-1].Result != c.NoFailure {
		i := n - 1
		for i >= 0 && log.Samples[i].Result != c.NoFailure {
			i--
		}
		if i >= 0 {
			log.Gaps = append(log.Gaps, [2]time.Time{log.Samples[i].Start, s.End})
		}
	}
	log.Samples = append(log.Samples, s)
}

func (run *experiment) sample(ctx context.Context) sample {
	t := run.switching.Target
	start := time.Now().UTC()
	r := run.health(ctx, t, t.Address)
	return sample{start, time.Now().UTC(), r}
}

func (run *experiment) monitor(ctx context.Context, log *timeline, stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ctx.Done():
			return
		case <-ticker.C:
			log.append(run.sample(ctx))
		}
	}
}
