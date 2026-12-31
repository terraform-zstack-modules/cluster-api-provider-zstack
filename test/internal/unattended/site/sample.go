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

package site

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"time"

	strict "sigs.k8s.io/json"

	u "github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/unattended"
)

// ProbeTarget comes from the independent site inventory before stop.
// It never contains a credential or an arbitrary path.
type ProbeTarget struct{ AttemptUID, VMUUID, Server, CASHA256 string }
type sample struct {
	At    time.Time
	Ready bool
}
type trace struct {
	StopRequestedAt time.Time
	Target          ProbeTarget
	Samples         []sample
}

func ping(ctx context.Context, client *http.Client, server string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server+"/readyz", nil)
	if err != nil {
		return false, ErrObservation
	}
	resp, err := client.Do(req)
	if err != nil {
		var failure net.Error
		if ctx.Err() == nil && (errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, io.EOF) || errors.As(err, &failure) && failure.Timeout()) {
			return false, nil
		}
		return false, ErrObservation
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusOK:
		b, err := io.ReadAll(io.LimitReader(resp.Body, 32))
		if err != nil || strings.TrimSpace(string(b)) != "ok" {
			return false, ErrObservation
		}
		return true, nil
	case http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return false, nil
	default:
		return false, ErrObservation
	}
}

// Poll fresh TLS connections across the interruption. Authorization errors,
// changed roots and redirects cannot be counted as service outages.
func (t *trace) collect(ctx context.Context, ca []byte, ready func() error) error {
	p := t.Target
	ip, err := netip.ParseAddrPort(strings.TrimPrefix(p.Server, "https://"))
	roots := x509.NewCertPool()
	if err != nil || !ip.Addr().Is4() || !ip.Addr().IsPrivate() || ip.Port() != 6443 || p.Server != "https://"+ip.String() ||
		u.Digest(ca) != p.CASHA256 || !roots.AppendCertsFromPEM(ca) {
		return ErrObservation
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	down := false
	for ctx.Err() == nil && len(t.Samples) < 100000 {
		ok, err := ping(ctx, client, p.Server)
		if err != nil {
			return err
		}
		if len(t.Samples) == 0 && !ok {
			return ErrObservation
		}
		t.Samples = append(t.Samples, sample{At: time.Now().UTC(), Ready: ok})
		if len(t.Samples) == 1 && ready() != nil {
			return ErrObservation
		}
		if !ok {
			down = true
		} else if down {
			return nil
		}
		select {
		case <-ctx.Done():
			return ErrObservation
		case <-time.After(250 * time.Millisecond):
		}
	}
	return ErrObservation
}

func (t trace) outage(request time.Time) (Outage, error) {
	o := Outage{AttemptUID: t.Target.AttemptUID, VMUUID: t.Target.VMUUID, StopRequestedAt: request}
	if !request.Equal(t.StopRequestedAt) || request.Location() != time.UTC || len(t.Samples) < 3 || !t.Samples[0].Ready || !request.After(t.Samples[0].At) {
		return Outage{}, ErrObservation
	}
	var prev time.Time
	for i, s := range t.Samples {
		if s.At.Location() != time.UTC || !s.At.After(prev) || i > 0 && s.At.Sub(prev) > 3*time.Second {
			return Outage{}, ErrObservation
		}
		prev = s.At
		if !s.Ready && o.Down.IsZero() {
			o.Down = s.At
		}
		if s.Ready && !o.Down.IsZero() {
			if i != len(t.Samples)-1 || o.Down.Before(request) {
				return Outage{}, ErrObservation
			}
			o.Up = s.At
			raw, err := json.Marshal(t)
			if err != nil {
				return Outage{}, ErrObservation
			}
			o.Origin = u.Digest(raw)
			return o, nil
		}
	}
	return Outage{}, ErrObservation
}

func probe(ctx context.Context, source *os.Root, id string) (trace, error) {
	var t trace
	if receive(ctx, source, id+".target.json", &t.Target) != nil || t.Target.AttemptUID != id || len(t.Target.VMUUID) != 32 {
		return t, ErrObservation
	}
	ca, err := read(source, id+".workload.ca")
	if err != nil {
		return t, ErrObservation
	}
	err = t.collect(ctx, ca, func() error { return publish(source, id+".monitoring", []byte(id)) })
	return t, err
}

// VerifyOutage replays the original samples, including their cadence and
// pre-dispatch healthy baseline, against the independently approved annex.
func VerifyOutage(raw []byte, o Outage) bool {
	if len(raw) == 0 || len(raw) > 16<<20 || u.Digest(raw) != o.Origin {
		return false
	}
	var t trace
	if bad, err := strict.UnmarshalStrict(raw, &t); err != nil || len(bad) > 0 || !digest.MatchString(t.Target.CASHA256) || !attemptID.MatchString(t.Target.AttemptUID) || len(t.Target.VMUUID) != 32 {
		return false
	}
	ip, err := netip.ParseAddrPort(strings.TrimPrefix(t.Target.Server, "https://"))
	if err != nil || !ip.Addr().Is4() || !ip.Addr().IsPrivate() || ip.Port() != 6443 || t.Target.Server != "https://"+ip.String() {
		return false
	}
	got, err := t.outage(o.StopRequestedAt)
	return err == nil && got == o
}
