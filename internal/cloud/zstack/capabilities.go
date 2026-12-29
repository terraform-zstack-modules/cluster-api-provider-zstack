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

// Package zstack translates the account-scoped Cloud SDK protocol over an
// identity-managed HTTPS transport. It never instantiates the SDK HTTP client.
package zstack

import (
	"bytes"
	"context"
	"crypto/sha512"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unsafe"

	jsoniter "github.com/json-iterator/go"
	"github.com/modern-go/reflect2"
	"github.com/zstackio/zstack-sdk-go-v2/pkg/param"
	"github.com/zstackio/zstack-sdk-go-v2/pkg/util/timeutils"
	"github.com/zstackio/zstack-sdk-go-v2/pkg/view"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
)

// Profile is administrator-verified evidence for one release, account-backed
// project and L3 network. Never derive it from a Secret or a tenant's request.
// APIs maps each logical grant to ALL required backend API names. A positive
// MaxBootstrapBytes attests isolated user data delivery on this network.
// ProtectedBindings requires enforced exclusive UUID allocation and protected
// ownership tags. Ordinary editable user tags are insufficient.
type Profile struct {
	// PrincipalUUID pins a sub-user that has independently passed isolation checks.
	PrincipalUUID          string
	Scope                  c.Scope
	AccountUUID, NetworkID string
	APIs                   map[c.Permission][]string
	MaxBootstrapBytes      int
	ProtectedBindings      bool
}

// Resolve must obtain current evidence for the exact authenticated account.
// An unverified combination returns the zero profile.
type Resolve func(context.Context, c.Scope, string, string) Profile

type session struct {
	client            *http.Client
	endpoint          string
	scope             c.Scope
	resolve           Resolve
	id, account, user string
	// Pool serializes a fresh preflight and one synchronous dispatch.
	caps c.Capabilities
}

func (*session) String() string   { return "[redacted]" }
func (*session) GoString() string { return "[redacted]" }

var uuid = regexp.MustCompile("^[0-9a-f]{32}$")

// NewOpen supplies identity.NewPool with the Cloud login flow. Credentials
// are JSON with accountName, userName and password for a project sub-user.
func NewOpen(resolve Resolve) identity.Open {
	return func(ctx context.Context, reg identity.Registration, client *http.Client, credentials identity.Credentials) (identity.Session, error) {
		if resolve == nil || client == nil || !strings.HasPrefix(reg.Endpoint, "https://") ||
			reg.Scope.Platform != c.Cloud || !reg.VersionVerified {
			return nil, identity.ErrTargetDenied
		}
		s := &session{client: client, endpoint: strings.TrimSuffix(reg.Endpoint, "/"), scope: reg.Scope, resolve: resolve}
		var login param.LogInByUserDetailParam
		raw := credentials.Bytes()
		defer clear(raw)
		if json.Unmarshal(raw, &login) != nil || login.AccountName == "" || login.UserName == "" || login.Password == "" {
			return nil, identity.ErrLoginFailed
		}
		// The SDK field accountUuid has no omitempty. Even an empty string
		// makes Cloud bypass its account-name lookup.
		body := map[string]map[string]string{"logInByUser": {
			"accountName": login.AccountName, "userName": login.UserName,
			"password": fmt.Sprintf("%x", sha512.Sum512([]byte(login.Password))),
		}}
		var result struct{ Inventory view.SessionInventoryView }
		reason, trustErr := s.exchange(ctx, http.MethodPut, "accounts/users/login", body, &result)
		if trustErr != nil {
			return nil, trustErr
		}
		if reason == c.CredentialExpired {
			return nil, identity.ErrCredentialExpired
		}
		if reason != c.NoFailure || !uuid.MatchString(result.Inventory.Uuid) {
			return nil, identity.ErrLoginFailed
		}
		s.id, s.account, s.user = result.Inventory.Uuid, result.Inventory.AccountUuid, result.Inventory.UserUuid
		if !uuid.MatchString(s.account) || !uuid.MatchString(s.user) {
			return s, identity.ErrLoginFailed
		}
		return s, nil
	}
}

func (s *session) Revoke(ctx context.Context) error {
	s.caps = c.Capabilities{}
	if s.id == "" {
		return nil
	}
	if reason := s.call(ctx, http.MethodDelete, "accounts/sessions/"+s.id+"?deleteMode=", nil, nil); reason != c.NoFailure {
		return identity.ErrRevocationPending
	}
	s.id = ""
	return nil
}

func statusReason(status int) c.Reason {
	switch status {
	case http.StatusOK, http.StatusCreated, http.StatusNoContent, http.StatusAccepted:
		return c.NoFailure
	case http.StatusUnauthorized:
		return c.CredentialExpired
	case http.StatusForbidden:
		return c.PermissionDenied
	case http.StatusNotFound:
		return c.NotFound
	case http.StatusTooManyRequests:
		return c.RateLimited
	case http.StatusConflict:
		return c.Conflict
	case http.StatusRequestTimeout, http.StatusGatewayTimeout:
		return c.Timeout
	default:
		return c.InvalidResponse
	}
}

func (s *session) call(ctx context.Context, method, path string, payload, out any) c.Reason {
	// Compute operations expose only normalized receipts, even on TLS failures.
	reason, _ := s.exchange(ctx, method, path, payload, out)
	return reason
}

// The identity boundary additionally needs stable trust diagnostics during
// login. Never return the original HTTP error, which can contain sensitive URLs.
func (s *session) exchange(ctx context.Context, method, path string, payload, out any) (c.Reason, error) {
	var body io.Reader
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			return c.InvalidRequest, nil
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.endpoint+"/zstack/v1/"+path, body)
	if err != nil {
		return c.InvalidRequest, nil
	}
	req.GetBody = nil // no replayable body, including after a lost response
	req.Header.Set("Content-Type", "application/json")
	if s.id != "" {
		req.Header.Set("Authorization", "OAuth "+s.id)
		req.Header.Set("X-Session-Id", s.id)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		reason := c.Unconfirmed("", err).Reason()
		var cert *tls.CertificateVerificationError
		switch {
		case errors.As(err, &cert), errors.Is(err, identity.ErrTLSUntrusted):
			return reason, identity.ErrTLSUntrusted
		case errors.Is(err, identity.ErrTargetDenied):
			return reason, identity.ErrTargetDenied
		}
		return reason, nil
	}
	defer func() { _ = resp.Body.Close() }()
	if reason := statusReason(resp.StatusCode); reason != c.NoFailure {
		return reason, nil
	}
	return decodeResponse(resp, out), nil
}

// Keep the SDK inventory types, including nested NIC and volume dates.
// Only this transport accepts the Cloud date layout. The SDK's generic
// JSON converter also coerces scalar types and may log malformed values.
var responseJSON = func() jsoniter.API {
	api := jsoniter.Config{}.Froze()
	api.RegisterExtension(jsoniter.DecoderExtension{reflect2.TypeOf(time.Time{}): cloudTimeDecoder{}})
	return api
}()

type cloudTimeDecoder struct{}

func (cloudTimeDecoder) Decode(dst unsafe.Pointer, iter *jsoniter.Iterator) {
	if iter.ReadNil() {
		return
	}
	value := iter.ReadString()
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		parsed, err = timeutils.ParseZStackDate(value)
		if err != nil {
			iter.ReportError("time.Time", "invalid Cloud timestamp")
			return
		}
	}
	// The local extension is registered for exactly time.Time.
	*(*time.Time)(dst) = parsed
}

func decodeResponse(resp *http.Response, out any) c.Reason {
	const limit = 4 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return c.Unconfirmed("", err).Reason()
	}
	if out == nil && resp.StatusCode == http.StatusNoContent {
		return c.NoFailure
	}
	var meta struct {
		Error    json.RawMessage
		Success  *bool
		Location string
	}
	if len(data) > limit || json.Unmarshal(data, &meta) != nil || len(meta.Error) > 0 || (meta.Success != nil && !*meta.Success) {
		return c.InvalidResponse
	}
	if out == nil {
		if resp.StatusCode != http.StatusOK || meta.Location != "" || !bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) {
			return c.InvalidResponse
		}
		return c.NoFailure
	}
	if resp.StatusCode == http.StatusAccepted && meta.Location == "" {
		return c.InvalidResponse
	}
	if _, write := out.(*submission); !write && (resp.StatusCode != http.StatusOK || meta.Location != "") {
		return c.InvalidResponse
	}
	if responseJSON.Unmarshal(data, out) != nil {
		return c.InvalidResponse
	}
	return c.NoFailure
}

var grants = [...]c.Permission{c.ScopeRead, c.CatalogUse, c.BootstrapDeliver, c.VMCreate, c.OperationRead, c.VMRetire}

func (s *session) permissions(ctx context.Context, p Profile) (map[c.Permission]c.Decision, c.Reason) {
	var names []string
	for _, grant := range grants {
		if len(p.APIs[grant]) == 0 {
			return nil, c.PermissionUnknown
		}
		for _, name := range p.APIs[grant] {
			if strings.TrimSpace(name) == "" {
				return nil, c.PermissionUnknown
			}
			names = append(names, name)
		}
	}
	req := param.CheckApiPermissionParam{Params: param.CheckApiPermissionParamDetail{UserUuid: &s.user, ApiNames: names}}
	var result view.CheckApiPermissionView
	if reason := s.call(ctx, http.MethodPut, "accounts/permissions/actions", req, &result); reason != c.NoFailure {
		return nil, reason
	}
	decisions := make(map[c.Permission]c.Decision)
	for _, grant := range grants {
		for _, name := range p.APIs[grant] {
			switch result.Inventory[name] {
			case "Allow":
			case "Deny":
				return nil, c.PermissionDenied
			default:
				return nil, c.PermissionUnknown
			}
		}
		decisions[grant] = c.Allowed
	}
	return decisions, c.NoFailure
}

// Query by exact identifiers, never by a display name. Truncated evidence
// must not conceal a second matching resource or a conflicting owner tag.
func query[T any](ctx context.Context, s *session, path, filter string) ([]T, c.Reason) {
	q := param.NewQueryParam()
	q.AddQ(filter).Limit(100).ReplyWithCount(true)
	var response struct {
		Inventories []T
		Total       *int
	}
	if reason := s.call(ctx, http.MethodGet, path+"?"+q.Encode(), nil, &response); reason != c.NoFailure {
		return nil, reason
	}
	if response.Inventories == nil || (response.Total != nil && *response.Total != len(response.Inventories)) || len(response.Inventories) >= 100 {
		return nil, c.InvalidResponse
	}
	return response.Inventories, c.NoFailure
}

func (s *session) Capabilities(ctx context.Context, scope c.Scope, network string) (c.Capabilities, c.Reason) {
	s.caps = c.Capabilities{}
	if s.id == "" {
		return c.Capabilities{}, c.CredentialExpired
	}
	if scope != s.scope || !uuid.MatchString(network) {
		return c.Capabilities{}, c.ScopeMismatch
	}
	profile := s.resolve(ctx, scope, s.account, network)
	if profile.Scope != s.scope || profile.AccountUUID != s.account || profile.NetworkID != network {
		return c.Capabilities{}, c.ScopeMismatch
	}
	if profile.PrincipalUUID != "" && profile.PrincipalUUID != s.user {
		return c.Capabilities{}, c.PermissionDenied
	}
	if !profile.ProtectedBindings {
		return c.Capabilities{}, c.PermissionUnknown
	}
	grantsByAction, reason := s.permissions(ctx, profile)
	if reason != c.NoFailure {
		return c.Capabilities{}, reason
	}
	nets, reason := query[view.L3NetworkInventoryView](ctx, s, "l3-networks", "uuid="+network)
	if reason != c.NoFailure {
		return c.Capabilities{}, reason
	}
	if len(nets) != 1 || nets[0].UUID != network {
		return c.Capabilities{}, c.ScopeMismatch
	}
	caps := c.Capabilities{Scope: scope, NetworkID: network, Permissions: grantsByAction, TaskQuery: c.Denied,
		Network: c.Denied, BootstrapDelivery: c.Denied, MaxBootstrapBytes: profile.MaxBootstrapBytes}
	if nets[0].State == "Enabled" {
		for _, service := range nets[0].NetworkServices {
			if service.L3NetworkUuid != network || service.NetworkServiceProviderUuid == "" {
				continue
			}
			switch service.NetworkServiceType {
			case "DHCP":
				caps.Network = c.Allowed
			case "Userdata":
				caps.BootstrapDelivery = c.Allowed
			}
		}
	}
	s.caps = caps
	caps.Permissions = maps.Clone(grantsByAction)
	return caps, c.NoFailure
}
