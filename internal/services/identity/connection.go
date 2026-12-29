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

// Package identity resolves registered connections and manages scoped platform sessions.
package identity

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

// Request is derived from the cluster. Bound, when set, comes from the protected
// binding, never from fields that can be supplied by the requesting tenant.
type Request struct {
	Namespace        string
	Platform         contracts.Platform
	Project          string
	NetworkID        string
	ConnectionSecret types.NamespacedName
	Bound            *contracts.Scope
}

// Registration is the trusted grant for one authenticated tenant and backend.
// A different backend must receive a new ConnectionID. Neither the endpoint
// nor the trust bundle reference is accepted from the cluster or credentials.
type Registration struct {
	Tenant            string
	Scope             contracts.Scope
	Endpoint          string
	AllowInsecureHTTP bool
	Credential, CA    types.NamespacedName
	VersionVerified   bool
}

// PrivateHTTPOrigin accepts only canonical numeric authorities. DNS, proxies
// and implicit ports cannot select a different peer after authorization.
func PrivateHTTPOrigin(endpoint string) bool {
	ap, err := netip.ParseAddrPort(strings.TrimPrefix(endpoint, "http://"))
	return err == nil && ap.Addr().Is4() && ap.Addr().IsPrivate() && ap.Port() != 0 && endpoint == "http://"+ap.String()
}

// ValidTrust requires exactly one trust mode in the protected registration.
func (reg Registration) ValidTrust() bool {
	if reg.AllowInsecureHTTP {
		return reg.CA == (types.NamespacedName{}) && PrivateHTTPOrigin(reg.Endpoint)
	}
	return strings.HasPrefix(reg.Endpoint, "https://") && reg.CA.Namespace == reg.Credential.Namespace && !blank(reg.CA.Name) && reg.CA != reg.Credential
}

// Authorize must check the authenticated principal in ctx before returning an
// authorized registration. A denied lookup must not disclose Secret existence.
type Authorize func(ctx context.Context, req Request) (Registration, error)

func (authorize Authorize) resolve(ctx context.Context, req Request) (Registration, error) {
	key := req.ConnectionSecret
	if key.Namespace != req.Namespace || blank(req.Namespace, key.Name, req.Project, req.NetworkID) {
		return Registration{}, ErrAccessDenied
	}
	reg, err := authorize(ctx, req)
	if err != nil || reg.Credential != key || !reg.ValidTrust() || reg.Scope.Namespace != req.Namespace ||
		blank(reg.Tenant, reg.Scope.ConnectionID) {
		return Registration{}, ErrAccessDenied
	}
	if req.Bound != nil && (*req.Bound != reg.Scope || req.Project != req.Bound.Project || req.Platform != req.Bound.Platform) {
		return Registration{}, ErrBindingImmutable
	}
	if req.Platform != reg.Scope.Platform || req.Project != reg.Scope.Project ||
		(req.Platform != contracts.Cloud && req.Platform != contracts.ZSvirt) {
		return Registration{}, ErrAccessDenied
	}
	if !reg.VersionVerified {
		return Registration{}, ErrVersionUnverified
	}
	return reg, nil
}

func blank(values ...string) bool {
	for _, v := range values {
		if strings.TrimSpace(v) == "" {
			return true
		}
	}
	return false
}

type revision struct {
	uid     types.UID
	version string
}

type versions struct {
	credential, ca revision
}

// Credentials contains only the payload of the approved Secret key. Openers
// must consume it synchronously and retain only the resulting platform session.
type Credentials struct{ data []byte }

func (Credentials) String() string   { return "[redacted]" }
func (Credentials) GoString() string { return "[redacted]" }
func (c Credentials) Bytes() []byte  { return bytes.Clone(c.data) }

// MarshalJSON keeps the payload private even if metadata is exported later.
func (Credentials) MarshalJSON() ([]byte, error) { return []byte("{}"), nil }

type material struct {
	versions    versions
	credentials Credentials
	ca          []byte
}

func readSecret(ctx context.Context, reader client.Reader, key types.NamespacedName, field string) (revision, []byte, error) {
	var s corev1.Secret
	if err := reader.Get(ctx, key, &s); err != nil || client.ObjectKeyFromObject(&s) != key ||
		s.UID == "" || s.ResourceVersion == "" || s.DeletionTimestamp != nil || len(s.Data[field]) == 0 {
		return revision{}, nil, ErrSecretUnavailable
	}
	return revision{s.UID, s.ResourceVersion}, s.Data[field], nil
}

func readMaterial(ctx context.Context, reader client.Reader, reg Registration) (material, error) {
	cred, payload, err := readSecret(ctx, reader, reg.Credential, "credentials")
	if err != nil {
		return material{}, err
	}
	if reg.AllowInsecureHTTP {
		return material{versions: versions{credential: cred}, credentials: Credentials{bytes.Clone(payload)}}, nil
	}
	ca, bundle, err := readSecret(ctx, reader, reg.CA, "ca.crt")
	if err != nil {
		return material{}, err
	}
	return material{versions{cred, ca}, Credentials{bytes.Clone(payload)}, bundle}, nil
}

// lockedTransport prevents an SDK-supplied absolute URL or Host override from
// sending session data outside the registered origin.
type lockedTransport struct {
	*http.Transport
	scheme, host string
}

func (tr lockedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != tr.scheme || req.URL.Opaque != "" || req.URL.Host != tr.host || req.URL.User != nil ||
		(req.Host != "" && req.Host != tr.host) {
		return nil, ErrTargetDenied
	}
	return tr.Transport.RoundTrip(req)
}

// AllowsClient additionally requires a pinned, direct client for cleartext.
func (reg Registration) AllowsClient(hc *http.Client) bool {
	if !reg.AllowInsecureHTTP {
		return strings.HasPrefix(reg.Endpoint, "https://")
	}
	tr, ok := hc.Transport.(lockedTransport)
	return reg.ValidTrust() && ok && tr.scheme == "http" && reg.Endpoint == "http://"+tr.host && tr.Proxy == nil && hc.CheckRedirect != nil
}

// NewHTTPClient fixes both scheme and authority for this session. TLS
// verification failures never trigger a plaintext fallback.
func (reg Registration) NewHTTPClient(ca []byte, timeout time.Duration) (*http.Client, error) {
	u, err := url.Parse(reg.Endpoint)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" ||
		u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, ErrTargetDenied
	}
	tr := &http.Transport{IdleConnTimeout: timeout}
	if reg.AllowInsecureHTTP {
		if !reg.ValidTrust() || len(ca) != 0 {
			return nil, ErrTargetDenied
		}
	} else {
		if u.Scheme != "https" {
			return nil, ErrTargetDenied
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(ca) {
			return nil, ErrTLSUntrusted
		}
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: u.Hostname()}
		tr.TLSHandshakeTimeout = timeout
	}
	return &http.Client{
		Transport:     lockedTransport{tr, u.Scheme, u.Host},
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return ErrTargetDenied },
	}, nil
}

func loginFailure(err error) error {
	var invalidCert *tls.CertificateVerificationError
	switch {
	case errors.As(err, &invalidCert), errors.Is(err, ErrTLSUntrusted):
		return ErrTLSUntrusted
	case errors.Is(err, ErrTargetDenied):
		return ErrTargetDenied
	case errors.Is(err, ErrCredentialExpired):
		return ErrCredentialExpired
	default:
		return ErrLoginFailed
	}
}
