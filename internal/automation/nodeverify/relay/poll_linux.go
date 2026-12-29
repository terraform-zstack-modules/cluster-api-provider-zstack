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

package relay

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/guestobserver"
)

// Poll handles at most one challenge. The protected DaemonSet supplies the
// cluster-specific management origin, trust bundle and its own Downward API
// Pod UID. Read a fresh projected token for each poll. Poll clears that slice.
func Poll(ctx context.Context, origin, podUID string, roots *x509.CertPool, token []byte) error {
	return (handler{run: guestobserver.Run}).poll(ctx, origin, podUID, roots, token)
}

func (h handler) poll(ctx context.Context, origin, podUID string, roots *x509.CertPool, token []byte) error {
	defer clear(token)
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || origin != "https://"+u.Host || roots == nil ||
		len(podUID) == 0 || strings.Trim(podUID, "0123456789abcdef-") != "" || len(token) == 0 || len(token) > 8192 {
		return errDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots.Clone()}, MaxConnsPerHost: 1, DisableCompression: true}
	defer tr.CloseIdleConnections()
	send := func(method string, body []byte) ([]byte, error) {
		req, e := http.NewRequestWithContext(ctx, method, origin+"/capz.guest/v1/"+podUID, bytes.NewReader(body))
		if e != nil {
			return nil, errDenied
		}
		req.Header.Set("Authorization", "Bearer "+string(token))
		req.Header.Set("Cache-Control", "no-store")
		req.Header.Set("Content-Type", "application/json")
		res, e := tr.RoundTrip(req)
		if e != nil {
			return nil, errDenied
		}
		defer func() { _ = res.Body.Close() }()
		if len(res.Header.Values("Content-Encoding")) > 0 || res.Header.Get("Cache-Control") != "no-store" {
			return nil, errDenied
		}
		if method == http.MethodPost && res.StatusCode == http.StatusNoContent {
			return nil, nil
		}
		if method != http.MethodGet || res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "application/json" {
			return nil, errDenied
		}
		data, e := io.ReadAll(io.LimitReader(res.Body, wire.MaxBytes+1))
		if e != nil || len(data) > wire.MaxBytes {
			return nil, errDenied
		}
		return data, nil
	}
	raw, err := send(http.MethodGet, nil)
	if err != nil {
		return errDenied
	}
	if _, err = wire.ParseChallenge(raw, time.Now()); err != nil {
		return errDenied
	}
	var out bytes.Buffer
	if h.run(ctx, bytes.NewReader(raw), &out) != nil || out.Len() > wire.MaxBytes {
		return errDenied
	}
	if _, err = wire.ParseResponse(out.Bytes()); err != nil {
		return errDenied
	}
	_, err = send(http.MethodPost, out.Bytes())
	return err
}
