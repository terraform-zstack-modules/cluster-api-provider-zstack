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

// Package zsvirt adapts ZSphere job receipts to the project-scoped VM service.
package zsvirt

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
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	strict "sigs.k8s.io/json"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	sdk "github.com/terraform-zstack-modules/zsphere-sdk-go/pkg/client"
	"github.com/terraform-zstack-modules/zsphere-sdk-go/pkg/param"
)

// Profile is administrator-verified evidence for one release, account-backed
// project and L3 network. Never derive it from a Secret or a tenant's request.
// APIs maps each logical grant to ALL required backend API names. A positive
// MaxBootstrapBytes attests isolated user data delivery on this network.
// ProtectedBindings requires enforced exclusive UUID allocation and protected
// ownership tags. Ordinary editable user tags are insufficient.
type Profile struct {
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
	sdk               *sdk.ZSClient
	endpoint          string
	scope             c.Scope
	resolve           Resolve
	accountMode       bool
	id, account, user string
	// Pool serializes a fresh preflight and one synchronous dispatch.
	caps c.Capabilities
}

func (*session) String() string   { return "[redacted]" }
func (*session) GoString() string { return "[redacted]" }

const stateEnabled = "Enabled"

var uuid = regexp.MustCompile("^[0-9a-f]{32}$")

// NewOpen supplies identity.NewPool with the ZSphere login flow. Credentials
// are JSON with accountName, userName and password for a project sub-user.
func NewOpen(resolve Resolve) identity.Open {
	return newOpen(resolve, false)
}

// NewAccountOpen is only for verified project-dedicated Normal accounts.
// An unsupported sub-user API must never trigger an account login fallback.
func NewAccountOpen(resolve Resolve) identity.Open {
	return newOpen(resolve, true)
}

// NewAccountLifecycleOpen enables the same retirement controls for Normal accounts.
func NewAccountLifecycleOpen(resolve Resolve, controls Retirement) identity.Open {
	open := NewAccountOpen(resolve)
	return func(ctx context.Context, reg identity.Registration, client *http.Client, credentials identity.Credentials) (identity.Session, error) {
		login, err := open(ctx, reg, client, credentials)
		if err != nil {
			return login, err
		}
		return &lifecycle{session: login.(*session), controls: controls}, nil
	}
}

func loginRequest(raw []byte, accountMode bool) (string, map[string]map[string]string) {
	if accountMode {
		var login struct {
			AccountName string `json:"accountName"`
			Password    string `json:"password"`
		}
		problems, err := strict.UnmarshalStrict(raw, &login)
		if err != nil || len(problems) != 0 || strings.TrimSpace(login.AccountName) == "" || login.Password == "" {
			return "", nil
		}
		return "accounts/login", map[string]map[string]string{"logInByAccount": {
			"accountName": login.AccountName, "password": fmt.Sprintf("%x", sha512.Sum512([]byte(login.Password))),
		}}
	}
	var login param.LogInByUserDetailParam
	if json.Unmarshal(raw, &login) != nil || login.AccountName == "" || login.UserName == "" || login.Password == "" {
		return "", nil
	}
	// SDK v1.2.0 always emits accountUuid. Send only the named account.
	return "accounts/users/login", map[string]map[string]string{"logInByUser": {
		"accountName": login.AccountName, "userName": login.UserName, "password": fmt.Sprintf("%x", sha512.Sum512([]byte(login.Password))),
	}}
}

func newOpen(resolve Resolve, accountMode bool) identity.Open {
	return func(ctx context.Context, reg identity.Registration, client *http.Client, credentials identity.Credentials) (identity.Session, error) {
		if resolve == nil || client == nil || !reg.AllowsClient(client) ||
			reg.Scope.Platform != c.ZSvirt || !reg.VersionVerified {
			return nil, identity.ErrTargetDenied
		}
		s := &session{client: client, endpoint: strings.TrimSuffix(reg.Endpoint, "/"), scope: reg.Scope, resolve: resolve, accountMode: accountMode}
		var err error
		s.sdk, err = managementClient(s.endpoint, client, accountMode)
		if err != nil {
			return nil, err
		}
		raw := credentials.Bytes()
		defer clear(raw)
		path, body := loginRequest(raw, accountMode)
		if body == nil {
			return nil, identity.ErrLoginFailed
		}
		var result struct {
			Inventory struct{ UUID, AccountUUID, UserUUID string }
		}
		reason, trustErr := s.exchange(ctx, http.MethodPut, path, body, &result)
		if trustErr != nil {
			return nil, trustErr
		}
		if reason == c.CredentialExpired {
			return nil, identity.ErrCredentialExpired
		}
		if reason != c.NoFailure || !uuid.MatchString(result.Inventory.UUID) {
			return nil, identity.ErrLoginFailed
		}
		s.id, s.account, s.user = result.Inventory.UUID, result.Inventory.AccountUUID, result.Inventory.UserUUID
		if !uuid.MatchString(s.account) || (accountMode && s.user != "") || (!accountMode && !uuid.MatchString(s.user)) {
			return s, identity.ErrLoginFailed
		}
		s.sdk.LoadSession(s.id)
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
	s.sdk.LoadSession("")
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

// The SDK requires a concrete transport and enforces its own origin and
// redirect checks. Preserve the pool's isolated CA and TLS policy, and
// never retain a password for relogin or automatically replay a write.
func managementClient(endpoint string, hc *http.Client, accountMode bool) (*sdk.ZSClient, error) {
	u, err := url.Parse(endpoint)
	cloner, ok := hc.Transport.(interface{ Clone() *http.Transport })
	if err != nil || !ok || (u.Scheme != "https" && !identity.PrivateHTTPOrigin(endpoint)) || u.Hostname() == "" || u.Path != "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, identity.ErrTargetDenied
	}
	tr := cloner.Clone()
	if u.Scheme == "https" && (tr.TLSClientConfig == nil || tr.TLSClientConfig.InsecureSkipVerify || tr.TLSClientConfig.RootCAs == nil) {
		return nil, identity.ErrTLSUntrusted
	}
	tr.Proxy = nil
	tr.DisableKeepAlives = true
	port := 443
	if u.Port() != "" {
		port, err = strconv.Atoi(u.Port())
		if err != nil || port < 1 || port > 65535 {
			return nil, identity.ErrTargetDenied
		}
	}
	host := u.Hostname()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	cfg := sdk.NewZSConfig(host, port, "zstack").LoginAccountUser("", "", "").WithAPITransport(u.Scheme, tr).RetryTimes(0)
	if accountMode {
		cfg.LoginAccount("", "")
	}
	return sdk.NewZSClient(cfg), nil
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
	if resp.StatusCode != http.StatusOK || meta.Location != "" || json.Unmarshal(data, out) != nil {
		return c.InvalidResponse
	}
	return c.NoFailure
}

var grants = [...]c.Permission{c.ScopeRead, c.CatalogUse, c.BootstrapDeliver, c.VMCreate, c.OperationRead, c.VMRetire}

func (s *session) permissions(ctx context.Context, p Profile) (map[c.Permission]c.Decision, c.Reason) {
	if s.accountMode {
		return s.accountPermissions(ctx, p)
	}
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
	// v1.2.0 does not expose the permission action. A target without
	// this check cannot establish the grants required for this profile.
	req := map[string]any{"checkApiPermission": map[string]any{"userUuid": s.user, "apiNames": names}}
	var result struct{ Inventory map[string]string }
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
		if reason == c.NotFound {
			return nil, c.InvalidResponse
		}
		return nil, reason
	}
	if response.Inventories == nil || (response.Total != nil && *response.Total != len(response.Inventories)) || len(response.Inventories) >= 100 {
		return nil, c.InvalidResponse
	}
	return response.Inventories, c.NoFailure
}

// Decode only the required inventory fields, independent of platform date layouts.
type networkRow struct {
	UUID, State     string
	System          *bool
	NetworkServices []struct{ L3NetworkUuid, NetworkServiceProviderUuid, NetworkServiceType string }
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
	if !profile.ProtectedBindings {
		return c.Capabilities{}, c.PermissionUnknown
	}
	grantsByAction, reason := s.permissions(ctx, profile)
	if reason != c.NoFailure {
		return c.Capabilities{}, reason
	}
	nets, reason := query[networkRow](ctx, s, "l3-networks", "uuid="+network)
	if reason != c.NoFailure {
		return c.Capabilities{}, reason
	}
	if len(nets) != 1 || nets[0].UUID != network {
		return c.Capabilities{}, c.ScopeMismatch
	}
	caps := c.Capabilities{Scope: scope, NetworkID: network, Permissions: grantsByAction, TaskQuery: c.Allowed,
		Network: c.Denied, BootstrapDelivery: c.Denied, MaxBootstrapBytes: profile.MaxBootstrapBytes}
	if nets[0].State == stateEnabled && nets[0].System != nil && !*nets[0].System {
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
	if caps.Network == c.Allowed && caps.BootstrapDelivery == c.Allowed && caps.MaxBootstrapBytes > 0 {
		s.caps = caps
	}
	caps.Permissions = maps.Clone(grantsByAction)
	return caps, c.NoFailure
}

// AccountAPIs returns the minimum API set for the account-based project
// profile. A resolver may require additional APIs but may not omit these.
func AccountAPIs() map[c.Permission][]string {
	const header = "org.zstack.header."
	const create = header + "vm.APICreateVmInstanceMsg"
	return map[c.Permission][]string{
		c.ScopeRead:        {header + "identity.APIQueryAccountMsg", header + "identity.role.api.APIGetRolePolicyActionsMsg"},
		c.CatalogUse:       {header + "image.APIQueryImageMsg", header + "configuration.APIQueryInstanceOfferingMsg", header + "network.l3.APIQueryL3NetworkMsg"},
		c.BootstrapDeliver: {create}, c.VMCreate: {create},
		c.OperationRead: {header + "vm.APIQueryVmInstanceMsg", header + "identity.APIQueryAccountResourceRefMsg", header + "tag.APIQueryUserTagMsg"},
		c.VMRetire:      {header + "vm.APIDestroyVmInstanceMsg"},
	}
}

type accountPolicies struct {
	Roles    []struct{ UUID, Type string }
	Policies []string
}

var (
	policyPattern = regexp.MustCompile(`^(\.[A-Za-z0-9_]+)+\.(API[A-Za-z0-9_]+Msg|\*\*?)$`)
	apiName       = regexp.MustCompile(`^org\.zstack(\.[A-Za-z0-9_]+)+\.API[A-Za-z0-9_]+Msg$`)
)

func (a accountPolicies) actions() map[string]bool {
	if len(a.Roles) == 0 || len(a.Policies) == 0 {
		return nil
	}
	for _, role := range a.Roles {
		if !uuid.MatchString(role.UUID) || (role.Type != "Predefined" && role.Type != "Customized") {
			return nil
		}
	}
	allow := make(map[string]bool, len(a.Policies))
	for _, pattern := range a.Policies {
		// Exclude and resource-qualified statements cannot prove unconditional access.
		if !policyPattern.MatchString(pattern) || pattern == ".header.**" {
			return nil
		}
		allow[pattern] = true
	}
	return allow
}

// ZSvirt PolicyUtils matches * within one package and ** recursively.
func matchesAction(allow map[string]bool, name string) bool {
	short := strings.TrimPrefix(name, "org.zstack")
	pkg := short[:strings.LastIndexByte(short, '.')]
	if allow[short] || allow[pkg+".*"] {
		return true
	}
	for pkg != "" {
		if allow[pkg+".**"] {
			return true
		}
		pkg = pkg[:strings.LastIndexByte(pkg, '.')]
	}
	return false
}

func (s *session) accountPermissions(ctx context.Context, p Profile) (map[c.Permission]c.Decision, c.Reason) {
	type account struct{ UUID, Type, State string }
	rows, reason := query[account](ctx, s, "accounts", "uuid="+s.account)
	if reason != c.NoFailure {
		return nil, reason
	}
	if len(rows) != 1 || rows[0].UUID != s.account {
		return nil, c.ScopeMismatch
	}
	if rows[0].Type != "Normal" || rows[0].State != stateEnabled {
		return nil, c.PermissionDenied
	}
	var result accountPolicies
	// No showAllPolicies: that endpoint variant lists assignable actions,
	// not the currently authenticated account's attached policies.
	if reason = s.call(ctx, http.MethodGet, "identities/role/policy-actions", nil, &result); reason != c.NoFailure {
		return nil, reason
	}
	return result.check(p)
}

func (a accountPolicies) check(p Profile) (map[c.Permission]c.Decision, c.Reason) {
	allow := a.actions()
	if allow == nil {
		return nil, c.PermissionUnknown
	}
	decisions := make(map[c.Permission]c.Decision, len(grants))
	for grant, minimum := range AccountAPIs() {
		for _, required := range minimum {
			if !slices.Contains(p.APIs[grant], required) {
				return nil, c.PermissionUnknown
			}
		}
		for _, name := range p.APIs[grant] {
			if !apiName.MatchString(name) {
				return nil, c.PermissionUnknown
			}
			if !matchesAction(allow, name) {
				return nil, c.PermissionDenied
			}
		}
		decisions[grant] = c.Allowed
	}
	return decisions, c.NoFailure
}
