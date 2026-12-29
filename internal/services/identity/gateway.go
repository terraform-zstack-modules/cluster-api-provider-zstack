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

package identity

import (
	"context"
	"io"
	"net/http"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"
	strict "sigs.k8s.io/json"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

// GatewayAccess is reserved for a trusted site service, not a tenant pool.
// A new login is scoped to a single pre-authorized SDK operation.
type GatewayAccess CatalogAccess

func (a GatewayAccess) WithOperation(ctx context.Context, api client.Reader, open Open, network string, dispatch func(c.Compute) error) (err error) {
	reg := a.Registration
	if api == nil || open == nil || dispatch == nil || !reg.VersionVerified || reg.Scope.Namespace == reg.Credential.Namespace ||
		!reg.ValidTrust() || blank(network, reg.Tenant, reg.Credential.Namespace, reg.Credential.Name, reg.Scope.Namespace, reg.Scope.Project, reg.Scope.ConnectionID) {
		return ErrAccessDenied
	}
	expected := versions{revision{a.CredentialUID, a.CredentialVersion}, revision{a.CAUID, a.CAVersion}}
	material, err := readMaterial(ctx, api, reg)
	if err != nil {
		return err
	}
	defer clear(material.credentials.data)
	if material.versions != expected {
		return ErrConnectionChanged
	}
	hc, err := reg.NewHTTPClient(material.ca, 15*time.Second)
	if err != nil {
		return err
	}
	defer hc.CloseIdleConnections()
	session, err := open(ctx, reg, hc, material.credentials)
	if session != nil {
		defer func() {
			cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer stop()
			if revokeGateway(cleanup, session) != nil {
				err = ErrRevocationPending
			}
		}()
	}
	if err != nil || session == nil {
		return ErrLoginFailed
	}
	caps, reason := session.Capabilities(ctx, reg.Scope, network)
	if err = validate(caps, reason, reg.Scope, network); err != nil {
		return err
	}
	latest, err := readMaterial(ctx, api, reg)
	if err != nil {
		return err
	}
	defer clear(latest.credentials.data)
	if latest.versions != expected || ctx.Err() != nil {
		return ErrConnectionChanged
	}
	return dispatch(session)
}

type gatewayExitKey struct{}

// WithGatewayExitAudit associates one cleanup with its lease audit. No
// platform session identifier, authorization header or URL is passed out.
func WithGatewayExitAudit(ctx context.Context, record func() bool) context.Context {
	return context.WithValue(ctx, gatewayExitKey{}, record)
}

// ConfirmGatewayLogout accepts only the explicit negative answer for the
// exact session just revoked. Neither the URL nor any upstream error escapes.
func ConfirmGatewayLogout(ctx context.Context, hc *http.Client, endpoint, id string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"/zstack/v1/accounts/sessions/"+id+"/valid", nil)
	if err != nil {
		return ErrRevocationPending
	}
	req.Header.Set("Cache-Control", "no-store, no-cache")
	resp, err := hc.Do(req)
	if err != nil {
		return ErrRevocationPending
	}
	defer func() { _ = resp.Body.Close() }()
	const limit = 4096
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	defer clear(body)
	if err != nil || resp.StatusCode != http.StatusOK || len(body) > limit {
		return ErrRevocationPending
	}
	var result struct {
		Valid *bool `json:"valid"`
	}
	if bad, e := strict.UnmarshalStrict(body, &result); e != nil || len(bad) > 0 || result.Valid == nil || *result.Valid {
		return ErrRevocationPending
	}
	if record, ok := ctx.Value(gatewayExitKey{}).(func() bool); ok && !record() {
		return ErrRevocationPending
	}
	return nil
}

func revokeGateway(ctx context.Context, s Session) error {
	if checked, ok := s.(interface{ RevokeGateway(context.Context) error }); ok {
		return checked.RevokeGateway(ctx)
	}
	_ = s.Revoke(ctx)
	return ErrRevocationPending
}

// GatewayCatalog keeps the one-shot catalog checks while requiring the same
// logout readback as a write loan, including on partial login failures.
func GatewayCatalog(open Open) Open {
	return func(ctx context.Context, reg Registration, hc *http.Client, creds Credentials) (Session, error) {
		s, err := open(ctx, reg, hc, creds)
		if s == nil {
			return nil, err
		}
		reader, ok := s.(cloud.CatalogReader)
		if !ok {
			err = ErrAccessDenied
		}
		return gatewayCatalogSession{s, reader}, err
	}
}

type gatewayCatalogSession struct {
	Session
	cloud.CatalogReader
}

func (s gatewayCatalogSession) Revoke(ctx context.Context) error {
	return revokeGateway(ctx, s.Session)
}
