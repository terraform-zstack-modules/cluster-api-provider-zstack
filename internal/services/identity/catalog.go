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
	"time"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

// CatalogAccess is a one-shot read through protected site credentials. The
// compute pool intentionally requires namespace-local Secrets and VM rights.
// Do not weaken that boundary or expose the resulting session to the caller.
type CatalogAccess struct {
	Registration                 Registration
	CredentialUID, CAUID         types.UID
	CredentialVersion, CAVersion string
}

func (a CatalogAccess) Verify(ctx context.Context, api client.Reader, open Open, q cloud.CatalogQuery) (err error) {
	reg := a.Registration
	if api == nil || open == nil || !reg.VersionVerified || reg.Scope != q.Scope ||
		reg.Credential.Namespace == reg.Scope.Namespace || reg.Credential.Namespace != reg.CA.Namespace || reg.CA == reg.Credential ||
		blank(reg.Tenant, reg.Credential.Namespace, reg.Credential.Name, reg.CA.Name, reg.Scope.Namespace, reg.Scope.Project, reg.Scope.ConnectionID) {
		return ErrAccessDenied
	}
	const timeout = 15 * time.Second
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	expected := versions{revision{a.CredentialUID, a.CredentialVersion}, revision{a.CAUID, a.CAVersion}}
	material, err := readMaterial(ctx, api, reg)
	if err != nil {
		return err
	}
	defer clear(material.credentials.data)
	if material.versions != expected {
		return ErrConnectionChanged
	}
	hc, err := newHTTPClient(reg.Endpoint, material.ca, timeout)
	if err != nil {
		return err
	}
	defer hc.CloseIdleConnections()
	session, err := open(ctx, reg, hc, material.credentials)
	if session != nil {
		defer func() {
			cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), timeout)
			defer stop()
			if session.Revoke(cleanup) != nil {
				err = ErrRevocationPending
			}
		}()
	}
	if err != nil {
		return loginFailure(err)
	}
	reader, ok := session.(cloud.CatalogReader)
	if !ok {
		return ErrAccessDenied
	}
	if reason := reader.VerifyCatalog(ctx, q); reason != c.NoFailure {
		return ErrPermissionUnknown
	}
	latest, err := readMaterial(ctx, api, reg)
	if err != nil {
		return err
	}
	defer clear(latest.credentials.data)
	if latest.versions != expected {
		return ErrConnectionChanged
	}
	return ctx.Err()
}
