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

package main

import (
	"context"
	"encoding/json"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/zstack"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/zsvirt"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	lb "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/loadbalancer"
)

// The trusted operator hands one immutable, short-lived registration and
// the original client identity to this isolated process over stdin.
type config struct {
	Grant                                   cloud.Grant
	AttachID, DetachID                      string
	Endpoint, AccountUUID                   string
	APIs                                    map[c.Permission][]string
	MaxBootstrapBytes                       int
	ProtectedBindings, AccountMode          bool
	Credentials                             json.RawMessage
	PlatformCA, CA, Cert, Key, NamespaceUID string
}

// localMaterial exposes only the two entries from this registration.
// No management cluster login or persistent Secret copies are required.
type localMaterial struct {
	reg identity.Registration
	cfg *config
}

func (m localMaterial) Get(_ context.Context, key client.ObjectKey, obj client.Object, _ ...client.GetOption) error {
	s, ok := obj.(*corev1.Secret)
	if !ok {
		return identity.ErrAccessDenied
	}
	switch key {
	case m.reg.Credential:
		s.Data = map[string][]byte{"credentials": m.cfg.Credentials}
	case m.reg.CA:
		s.Data = map[string][]byte{"ca.crt": []byte(m.cfg.PlatformCA)}
	default:
		return identity.ErrAccessDenied
	}
	s.Name, s.Namespace = key.Name, key.Namespace
	s.UID = types.UID(m.cfg.Grant.GrantID + "/" + key.Name)
	s.ResourceVersion = m.cfg.Grant.GrantID
	return nil
}
func (localMaterial) List(context.Context, client.ObjectList, ...client.ListOption) error {
	return identity.ErrAccessDenied
}

func (cfg *config) open() identity.Open {
	key := cfg.Grant.Target.Key
	profile := zstack.Profile{Scope: key.Scope, NetworkID: key.NetworkID, AccountUUID: cfg.AccountUUID, APIs: cfg.APIs,
		MaxBootstrapBytes: cfg.MaxBootstrapBytes, ProtectedBindings: cfg.ProtectedBindings}
	if key.Scope.Platform == c.Cloud && !cfg.AccountMode {
		return zstack.NewOpen(func(context.Context, c.Scope, string, string) zstack.Profile { return profile })
	}
	if key.Scope.Platform != c.ZSvirt {
		return nil
	}
	resolve := func(context.Context, c.Scope, string, string) zsvirt.Profile {
		return zsvirt.Profile{Scope: key.Scope, NetworkID: key.NetworkID, AccountUUID: cfg.AccountUUID, APIs: cfg.APIs,
			MaxBootstrapBytes: cfg.MaxBootstrapBytes, ProtectedBindings: cfg.ProtectedBindings}
	}
	if cfg.AccountMode {
		return zsvirt.NewAccountOpen(resolve)
	}
	return zsvirt.NewOpen(resolve)
}

func (cfg *config) session() (*identity.Pool, identity.Request, error) {
	k := cfg.Grant.Target.Key
	ns := k.Scope.Namespace
	reg := identity.Registration{Tenant: k.Scope.Project, Scope: k.Scope, Endpoint: cfg.Endpoint, VersionVerified: true,
		Credential: client.ObjectKey{Namespace: ns, Name: "connection"},
		CA:         client.ObjectKey{Namespace: ns, Name: "platform-ca"}}
	req := identity.Request{Namespace: ns, Platform: k.Scope.Platform, Project: k.Scope.Project, NetworkID: k.NetworkID,
		ConnectionSecret: reg.Credential, Bound: &k.Scope}
	authorize := func(_ context.Context, r identity.Request) (identity.Registration, error) {
		if r != req || !time.Now().Before(cfg.Grant.ValidUntil) {
			return identity.Registration{}, identity.ErrAccessDenied
		}
		return reg, nil
	}
	pool, err := identity.NewPool(localMaterial{reg, cfg}, authorize, cfg.open(), 2*time.Minute)
	return pool, req, err
}

func (run *experiment) advance(ctx context.Context, g cloud.Grant, preflight bool) (bool, c.Reason) {
	cl := lb.Client{Store: run.listener, Grant: g}
	ctl := cloud.Controls{Client: cl, Resolve: cl.Resolve, Healthy: run.health}
	done, why := false, c.PermissionUnknown
	err := run.pool.WithSession(ctx, run.request, func(ctx context.Context, api c.Compute) {
		makeEndpoint := zstack.NewEndpoint
		if g.Target.Key.Scope.Platform == c.ZSvirt {
			makeEndpoint = zsvirt.NewEndpoint
		}
		ep := makeEndpoint(api, ctl)
		if preflight {
			why = ep.Preflight(ctx, g.Target)
			done = why == c.NoFailure
			return
		}
		done, why = ep.Reconcile(ctx, g.Target, g.Plan)
	})
	if err != nil {
		return false, c.PermissionUnknown
	}
	return done, why
}
