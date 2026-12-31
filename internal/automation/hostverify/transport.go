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

package hostverify

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"

	strict "sigs.k8s.io/json"

	a "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/hostverify/pinned"
)

const protocol = "capz.host/v1"

// The service must resolve the guest from its own authenticated records.
// Neither the expected VM nor a command can be selected in the payload.
type request struct {
	Version   string         `json:"version"`
	ID        string         `json:"id"`
	Operation string         `json:"operation"`
	Challenge wire.Challenge `json:"challenge"`
}

// Only Response originates in the guest. All other fields belong to the
// authenticated service. A bare guest response is never sufficient.
type proof struct {
	Version    string          `json:"version"`
	ID         string          `json:"id"`
	Task       string          `json:"task"`
	HostID     string          `json:"hostID"`
	SessionID  string          `json:"sessionID"`
	Subject    a.Subject       `json:"subject"`
	ValidUntil time.Time       `json:"validUntil"`
	Response   json.RawMessage `json:"response"`
}

func (cl *Client) exchange(ctx context.Context, id string, ch wire.Challenge, lease Lease) (a.Witness, error) {
	g := lease.Attachment.Grant
	body, err := json.Marshal(request{Version: protocol, ID: id, Operation: g.Operation.ID, Challenge: ch})
	if err != nil {
		return a.Witness{}, a.ErrHost
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cl.site.Endpoint, bytes.NewReader(body))
	if err != nil {
		return a.Witness{}, a.ErrHost
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	req.Close = true
	tr, expires, err := pinned.New(req.URL.Hostname(), cl.site.Roots, cl.site.ServerSPKI, lease.Client, nil)
	if err != nil {
		return a.Witness{}, a.ErrHost
	}
	defer tr.CloseIdleConnections()
	res, err := tr.RoundTrip(req)
	if err != nil {
		return a.Witness{}, a.ErrHost
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK || res.TLS == nil || len(res.TLS.VerifiedChains) == 0 ||
		res.Header.Get("Content-Type") != "application/json" || len(res.Header.Values("Content-Encoding")) != 0 {
		return a.Witness{}, a.ErrHost
	}
	const limit = 16 << 10
	raw, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || len(raw) > limit {
		return a.Witness{}, a.ErrHost
	}
	var p proof
	violations, err := strict.UnmarshalStrict(raw, &p)
	if err != nil || len(violations) > 0 || p.Version != protocol || p.ID != id || p.Subject != g.Subject ||
		p.Task != g.Receipt.TaskID() || p.HostID != lease.Attachment.HostID || p.SessionID != g.SessionID ||
		len(p.Response) == 0 || len(p.Response) > wire.MaxBytes {
		return a.Witness{}, a.ErrHost
	}
	for _, cert := range res.TLS.VerifiedChains[0] {
		if cert.NotAfter.Before(expires) {
			expires = cert.NotAfter
		}
	}
	if p.ValidUntil.Before(expires) {
		expires = p.ValidUntil
	}
	if !time.Now().Before(expires) {
		return a.Witness{}, a.ErrHost
	}
	return a.Witness{Subject: p.Subject, Principal: cl.verifier.Observer, SessionID: p.SessionID, ValidUntil: expires, Response: p.Response}, nil
}
