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

// Package gateway controls single-operation permissions on a preconfigured
// site gateway. Platform logins and dispatch remain in the existing SDK path.
package gateway

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
)

type Action string

const (
	ResolveMember  Action = "ResolveMember" // ReadOf only.
	ResolveCatalog Action = "ResolveCatalog"
	CreateVM       Action = "CreateVM"
	ReadOriginal   Action = "ReadOriginal"
	RemoveTag      Action = "RemoveTag"
	StopVM         Action = "StopVM"
	StartVM        Action = "StartVM"
	RetireVM       Action = "RetireVM"
	maxLease              = 60 * time.Second
)

var (
	ErrDenied     = errors.New("GatewayGrantDenied")
	ErrUncertain  = errors.New("GatewayResultUnknown")
	ErrRevocation = errors.New("GatewayRevocationPending")
	compact       = regexp.MustCompile("^[0-9a-f]{32}$")
	guid          = regexp.MustCompile("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
	digest        = regexp.MustCompile("^sha256:[0-9a-f]{64}$")
)

// Site is immutable per client. Cloud requires an isolated sub-user, ZSvirt
// requires its dedicated Normal account. No native fallback is available.
type Site struct {
	Scope                                   c.Scope
	AccountUUID, PrincipalUUID, AccountType string
}

// Target is the exact protected operation. Catalog reads cannot select a VM.
// Create is always the original create claim, including during retirement.
type Target struct {
	RequestUID                             string
	Action, ReadOf                         Action
	InfrastructureUID                      string
	Create                                 c.Operation
	OperationID, TaskID, TagUUID, RootUUID string
}

// Authorization comes from an independent live resolver. In particular a
// recovery authorization is not derived from an expired provisioning grant.
type Authorization struct {
	Site         Site
	Target       Target
	Binding      webhook.SiteBinding
	ApprovalID   string
	ValidUntil   time.Time
	Capabilities c.Decision
	// LogDigest pins the CAPZ status, logs, events and audit review.
	LogDigest     string
	LogValidUntil time.Time
}

// Resolve must re-read the original protected claim and verify the caller,
// policy generation, authenticated portal principal and exact action. For new
// VMs it must check the current signed-off image/network/log report as well.
type Resolve func(context.Context, Target) (Authorization, error)

func valid(re *regexp.Regexp, s string) bool {
	return re.MatchString(s) && strings.Trim(strings.TrimPrefix(s, "sha256:"), "0-") != ""
}

func (s Site) valid() bool {
	if !valid(guid, s.Scope.ConnectionID) || strings.TrimSpace(s.Scope.Namespace) == "" ||
		strings.TrimSpace(s.Scope.Project) == "" || !valid(compact, s.AccountUUID) || !valid(compact, s.PrincipalUUID) {
		return false
	}
	switch s.Scope.Platform {
	case c.Cloud:
		return s.AccountType == "SubUser" && s.AccountUUID != s.PrincipalUUID
	case c.ZSvirt:
		return s.AccountType == "Normal" && s.AccountUUID == s.PrincipalUUID
	}
	return false
}

func (t Target) valid(scope c.Scope) bool {
	if !valid(guid, t.RequestUID) {
		return false
	}
	if t.Action == ResolveCatalog {
		return t == (Target{RequestUID: t.RequestUID, Action: ResolveCatalog})
	}
	op := t.Create
	b := op.Binding
	if op.Check(scope, c.Create) != c.NoFailure || !valid(compact, op.ID) || !valid(compact, b.VMUUID) ||
		!valid(guid, t.InfrastructureUID) || !valid(guid, b.ClusterUID) || !valid(guid, b.MachineUID) ||
		t.InfrastructureUID == b.ClusterUID || b.ClusterUID == b.MachineUID || b.MachineUID == t.InfrastructureUID ||
		t.RequestUID == b.ClusterUID || t.RequestUID == t.InfrastructureUID || t.RequestUID == b.MachineUID {
		return false
	}
	return t.actionValid()
}

func (t Target) actionValid() bool {
	if t.Action == ReadOriginal {
		if t.ReadOf == "" || t.ReadOf == ReadOriginal || t.ReadOf == ResolveCatalog || t.TaskID != "" && !valid(compact, t.TaskID) {
			return false
		}
		if t.ReadOf == ResolveMember {
			return t.TagUUID == "" && t.RootUUID == "" && t.OperationID == t.Create.ID && (t.Create.Binding.Scope.Platform != c.ZSvirt || t.TaskID == "" || t.TaskID == t.Create.ID)
		}
		t.Action, t.ReadOf, t.TaskID = t.ReadOf, "", ""
		return t.actionValid()
	}
	if t.TaskID != "" || t.ReadOf != "" {
		return false
	}
	if t.Action == RetireVM {
		return t.OperationID == "retire-"+t.Create.ID && valid(compact, t.RootUUID) && t.TagUUID == ""
	}
	if t.RootUUID != "" || !valid(compact, t.OperationID) {
		return false
	}
	switch t.Action {
	case CreateVM:
		return t.TagUUID == "" && t.OperationID == t.Create.ID
	case RemoveTag:
		return valid(compact, t.TagUUID) && t.TagUUID != t.Create.Binding.VMUUID && t.TagUUID != t.Create.ID && t.OperationID != t.Create.ID
	case StopVM, StartVM:
		return t.TagUUID == "" && t.OperationID != t.Create.ID
	}
	return false
}

func (a Authorization) valid(site Site, t Target, now time.Time) bool {
	b := a.Binding
	if a.Site != site || a.Target != t || !valid(compact, a.ApprovalID) || !now.Before(a.ValidUntil) ||
		a.Capabilities != c.Allowed || b.ConnectionID != site.Scope.ConnectionID || !valid(guid, b.PolicyUID) ||
		b.PolicyGeneration < 1 || strings.TrimSpace(b.CredentialResourceVersion) == "" {
		return false
	}
	return t.Action != CreateVM || (valid(digest, a.LogDigest) && now.Before(a.LogValidUntil))
}
