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

package guestobserver

import (
	"context"
	"io"
	"net/http"
	"time"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
)

const (
	address    = "http://169.254.169.254"
	api        = "2021-03-23"
	metadata   = address + "/" + api + "/"
	maxPayload = 1 << 20
)

var direct = &http.Transport{
	DisableCompression:     true,
	DisableKeepAlives:      true,
	MaxResponseHeaderBytes: 4096,
	ResponseHeaderTimeout:  2 * time.Second,
}

// This is the original EC2-compatible ZStack endpoint. No proxy, redirects,
// DNS, alternate API version, retries or cloud-init user-data cache.
func fetch(ctx context.Context, transport http.RoundTripper, path string, id string) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metadata+path, nil)
	if err != nil {
		return wire.Unknown
	}
	req.Header.Set("Cache-Control", "no-store, no-cache, max-age=0")
	req.Header.Set("Pragma", "no-cache")
	req.Header.Set("Accept-Encoding", "identity")
	r, err := transport.RoundTrip(req)
	if err != nil {
		return wire.Unknown
	}
	defer func() { _ = r.Body.Close() }()
	if r.StatusCode != http.StatusOK || len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/octet-stream" ||
		r.ContentLength < 0 || r.ContentLength > maxPayload || len(r.TransferEncoding) != 0 {
		return wire.Unknown
	}
	for _, name := range []string{"Age", "Via", "X-Cache", "Content-Encoding", "Content-Range", "Location", "Warning"} {
		if len(r.Header.Values(name)) != 0 {
			return wire.Unknown
		}
	}
	if path == "meta-data/instance-id" {
		if r.ContentLength != int64(len(id)) {
			return wire.Unknown
		}
		data, err := io.ReadAll(io.LimitReader(r.Body, 33))
		if err != nil || string(data) != id {
			return wire.Unknown
		}
		return wire.Present
	}
	// Never persist, parse, log or return user data. An explicit, successful
	// zero-byte object is distinct from an HTTP error or truncated body.
	n, err := io.Copy(io.Discard, io.LimitReader(r.Body, maxPayload+1))
	if err != nil || n != r.ContentLength {
		return wire.Unknown
	}
	if n == 0 {
		return wire.Absent
	}
	return wire.Present
}

func sample(ctx context.Context, transport http.RoundTripper, id string) string {
	const instance = "meta-data/instance-id"
	if fetch(ctx, transport, instance, id) != wire.Present {
		return wire.Unknown
	}
	state := fetch(ctx, transport, "user-data", id)
	if state == wire.Unknown || fetch(ctx, transport, instance, id) != wire.Present || ctx.Err() != nil {
		return wire.Unknown
	}
	return state
}
