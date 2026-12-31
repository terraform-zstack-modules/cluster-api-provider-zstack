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

package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	strict "sigs.k8s.io/json"
)

const (
	protocol = "capz.gateway/v1"
	issue    = "Issue"
	activate = "Activate"
	revoke   = "Revoke"
	inspect  = "Inspect"
)

// Service comes exclusively from administrator-controlled site configuration.
// Credential belongs to the issuer control plane, not a platform principal.
type Service struct {
	URL          string
	Roots        *x509.CertPool
	ServerSPKI   [sha256.Size]byte
	Credential   tls.Certificate
	Coordination *Coordination `json:"-"`
}

func (Service) String() string               { return redacted }
func (Service) GoString() string             { return redacted }
func (Service) MarshalJSON() ([]byte, error) { return []byte("{}"), nil }

type issuer struct {
	service Service
	host    string
	expires time.Time
}
type proposal struct {
	Authorization Authorization
	Until         time.Time
}
type request struct {
	Command                *Command `json:"Command,omitempty"`
	Version, Method, Nonce string
	Ref                    Ref
	Proposal               *proposal `json:"Proposal,omitempty"`
}
type response struct {
	Result                 *Result `json:"Result,omitempty"`
	Version, Method, Nonce string
	Ref                    Ref
	ProposalSHA256         string
	State                  string
	ActiveSessions         *int
}

func connect(s Service) (*issuer, error) {
	u, err := url.Parse(s.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Path == "" ||
		s.Roots == nil || s.ServerSPKI == ([sha256.Size]byte{}) || len(s.Credential.Certificate) == 0 || s.Credential.PrivateKey == nil {
		return nil, ErrDenied
	}
	leaf, err := x509.ParseCertificate(s.Credential.Certificate[0])
	now := time.Now()
	if err != nil || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) || leaf.IsCA ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || sha256.Sum256(leaf.RawSubjectPublicKeyInfo) == s.ServerSPKI {
		return nil, ErrDenied
	}
	s.Roots = s.Roots.Clone()
	return &issuer{service: s, host: u.Hostname(), expires: leaf.NotAfter}, nil
}

func (i *issuer) transport(parent context.Context) *http.Transport {
	// All methods queue behind the same serialized dispatch. Share its
	// header wait, never the loan itself: the request retains the earlier
	// caller, authorization or recovery deadline. Dial still has its own cap.
	tr := &http.Transport{
		DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 8192,
		ResponseHeaderTimeout: 15 * time.Second,
	}
	tr.DialTLSContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		bounded, cancel := context.WithCancel(ctx)
		stop := context.AfterFunc(parent, cancel)
		defer func() { stop(); cancel() }()
		requested := false
		cfg := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: i.host, RootCAs: i.service.Roots,
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.VerifiedChains) == 0 || sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo) != i.service.ServerSPKI {
					return ErrDenied
				}
				return nil
			},
			GetClientCertificate: func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
				if info.SupportsCertificate(&i.service.Credential) != nil {
					return nil, ErrDenied
				}
				requested = true
				return &i.service.Credential, nil
			},
		}
		dialer := tls.Dialer{Config: cfg, NetDialer: &net.Dialer{Timeout: 3 * time.Second}}
		conn, err := dialer.DialContext(bounded, network, address)
		if err != nil {
			return nil, ErrDenied
		}
		if !requested || parent.Err() != nil {
			_ = conn.Close()
			return nil, ErrDenied
		}
		return conn, nil
	}
	return tr
}

func (i *issuer) call(ctx context.Context, ref Ref, method string, p *proposal) error {
	if ctx.Err() != nil || !time.Now().Before(i.expires) {
		return ErrDenied
	}
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	msg := request{Version: protocol, Ref: ref, Nonce: hex.EncodeToString(nonce[:]), Method: method, Proposal: p}
	raw, err := json.Marshal(msg)
	if err != nil || len(raw) > 16384 {
		return ErrDenied
	}
	answer, err := i.post(ctx, raw)
	if err != nil || !answer.matches(msg) {
		return ErrDenied
	}
	return nil
}

func (i *issuer) post(ctx context.Context, raw []byte) (response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, i.service.URL, bytes.NewReader(raw))
	if err != nil {
		return response{}, ErrDenied
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	req.Close = true
	tr := i.transport(ctx)
	defer tr.CloseIdleConnections()
	result, err := tr.RoundTrip(req)
	if err != nil {
		return response{}, ErrDenied
	}
	defer func() { _ = result.Body.Close() }()
	if result.StatusCode != http.StatusOK || len(result.Header.Values("Content-Type")) != 1 || result.Header.Get("Content-Type") != "application/json" ||
		len(result.Header.Values("Content-Encoding")) != 0 {
		return response{}, ErrDenied
	}
	data, err := io.ReadAll(io.LimitReader(result.Body, 4097))
	var answer response
	bad, decodeErr := strict.UnmarshalStrict(data, &answer)
	if err != nil || len(data) > 4096 || decodeErr != nil || len(bad) != 0 || ctx.Err() != nil {
		return response{}, ErrDenied
	}
	return answer, nil
}

func (r response) matches(q request) bool {
	if r.Version != protocol || r.Method != q.Method || r.Ref != q.Ref || r.Nonce != q.Nonce || r.ActiveSessions == nil {
		return false
	}
	if q.Method == execute {
		return r.State == "Consumed" && *r.ActiveSessions == 0 && r.Result != nil && r.ProposalSHA256 == key(q.Command)
	}
	if r.Result != nil {
		return false
	}
	if q.Proposal == nil {
		return (q.Method == revoke || q.Method == inspect) && r.State == "Revoked" && *r.ActiveSessions == 0 && r.ProposalSHA256 == ""
	}
	raw, err := json.Marshal(q.Proposal)
	sum := sha256.Sum256(raw)
	if err != nil || r.ProposalSHA256 != hex.EncodeToString(sum[:]) || !time.Now().Before(q.Proposal.Until) {
		return false
	}
	return q.Method == issue && r.State == "Pending" && *r.ActiveSessions == 0 ||
		q.Method == activate && r.State == "Active" && *r.ActiveSessions == 1
}
