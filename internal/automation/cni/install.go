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

// Package cni prepares and revokes workload-local privileges around the
// create-only, offline Calico installer.
package cni

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/workload"
	bundle "github.com/terraform-zstack-modules/cluster-api-provider-zstack/templates/addons/cni"
)

// RuntimeSHA256 pins the complete node image build lock from the reviewed
// release. The plugin-only inventory is deliberately insufficient.
const RuntimeSHA256 = "sha256:da6abd97a24c9607810eab49c5a1ff6b44ed1b00c32362d000c7e6a2618d8bdf"

type object = unstructured.Unstructured

// Plan comes from the protected registration, independently of Authority.
// SystemUID is the workload kube-system UID, never the management namespace.
type Plan struct {
	Target     bundle.Target
	Management delivery.ManagementTarget
	ClusterUID types.UID
	CASHA256   string
}

// Result never includes credentials or server-supplied error messages.
type Result struct {
	RuntimeCreated, ObjectsCreated   int
	Installed, CalicoReady, DNSReady bool
}

func path(o object) string { return bundle.Collection(o) + "/" + o.GetName() }

func matches(want, live object) bool {
	if !bundle.Matches(want, live) {
		return false
	}
	if want.GetKind() == "ServiceAccount" && want.GetName() == bundle.Account &&
		(live.Object["secrets"] != nil || live.Object["imagePullSecrets"] != nil) {
		return false
	}
	if want.GroupVersionKind().Group == "rbac.authorization.k8s.io" {
		// Extra aggregation or rule fields may grant privileges even when
		// every field declared in the bundle is still present.
		for _, key := range []string{"rules", "aggregationRule", "roleRef", "subjects"} {
			if !reflect.DeepEqual(want.Object[key], live.Object[key]) {
				return false
			}
		}
	}
	return true
}

func (c *api) inspect(ctx context.Context, objects []object) ([]object, error) {
	var missing []object
	for _, want := range objects {
		var live object
		err := c.call(ctx, http.MethodGet, path(want), nil, &live)
		if errors.Is(err, errAbsent) {
			missing = append(missing, want)
			continue
		}
		if err != nil {
			return nil, err
		}
		if !matches(want, live) {
			return nil, bundle.ErrConflict
		}
	}
	return missing, nil
}

func (c *api) install(ctx context.Context, temporary, objects, missing []object, ca, lock []byte, r *Result) (err error) {
	s, err := c.acquire(ctx, temporary)
	if err != nil {
		return err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if s.revoke(cleanup) != nil {
			err = errors.Join(err, ErrCleanup)
		}
	}()
	// Only the privileged preparer may create runtime RBAC, roles before bindings.
	grants := bundle.Grants(missing)
	for _, kind := range []string{"ClusterRole", "ClusterRoleBinding"} {
		if kind == "ClusterRoleBinding" {
			remaining, readErr := c.inspect(ctx, bundle.Grants(objects))
			if readErr != nil {
				return readErr
			}
			for _, item := range remaining {
				if item.GetKind() == "ClusterRole" {
					return bundle.ErrConflict
				}
			}
		}
		for _, want := range grants {
			if want.GetKind() != kind {
				continue
			}
			var live object
			if err := c.call(ctx, http.MethodPost, bundle.Collection(want), &want, &live); err != nil {
				return err
			}
			if !matches(want, live) {
				return bundle.ErrConflict
			}
			r.RuntimeCreated++
		}
	}
	if len(missing) == len(grants) {
		return nil
	}
	token, err := s.authorize(ctx)
	if err != nil {
		return err
	}
	r.ObjectsCreated, err = bundle.Install(ctx, c.plan.Target, lock, ca, token)
	return err
}

func (c *api) requireClean(ctx context.Context, temporary []object) error {
	// Never adopt, use or remove an unrelated installation identity.
	for _, want := range temporary {
		err := c.call(ctx, http.MethodGet, path(want), nil, &object{})
		if err == nil {
			return bundle.ErrConflict
		}
		if !errors.Is(err, errAbsent) {
			return err
		}
	}
	return nil
}

// Reconcile performs a bounded attempt. It is safe to call before any Node
// becomes Ready. Replaying a complete install performs no writes or token issuance.
func (p Plan) Reconcile(ctx context.Context, a Authority, lock []byte) (Result, error) {
	var result Result
	if digest(lock) != RuntimeSHA256 {
		return result, bundle.ErrMaterials
	}
	objects, err := bundle.Render(p.Target, lock)
	if err != nil {
		return result, err
	}
	temporary, err := bundle.InstallerPermissions()
	if err != nil {
		return result, err
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	c, err := connect(ctx, p, a)
	if err != nil {
		return result, err
	}
	defer c.client.CloseIdleConnections()
	if err = c.recover(ctx, temporary, false, nil); err != nil {
		return result, err
	}
	if err = c.preflight(ctx); err != nil {
		return result, err
	}
	if err = c.requireClean(ctx, temporary); err != nil {
		return result, err
	}
	missing, err := c.inspect(ctx, objects)
	if err != nil {
		return result, err
	}
	if len(missing) > 0 {
		if err = c.install(ctx, temporary, objects, missing, a.CA, lock, &result); err != nil {
			return result, err
		}
		if missing, err = c.inspect(ctx, objects); err != nil {
			return result, err
		}
		if len(missing) > 0 {
			return result, bundle.ErrConflict
		}
	}
	snapshot, err := workload.ReadNetwork(ctx, c.client, p.Target.Server)
	if err != nil || c.identity(ctx) != nil {
		return result, bundle.ErrAPI
	}
	if !snapshot.Calico.Installed || !snapshot.Controllers.Installed {
		return result, bundle.ErrConflict
	}
	result.Installed = true
	result.CalicoReady = snapshot.Calico.Ready && snapshot.Controllers.Ready
	result.DNSReady = snapshot.DNS.Ready && snapshot.DNSPublished
	return result, nil
}

// Revoke is for cancellation after fencing the old writer. It checks the
// immutable target and journal even if kubeadm or image evidence is now gone.
func (p Plan) Revoke(ctx context.Context, a Authority, receipt *Receipt) error {
	c, err := connect(ctx, p, a)
	if err != nil {
		return err
	}
	defer c.client.CloseIdleConnections()
	temporary, err := bundle.InstallerPermissions()
	if err != nil {
		return err
	}
	if err = c.recover(ctx, temporary, true, receipt); err != nil {
		return err
	}
	if c.requireClean(ctx, temporary) != nil {
		return ErrCleanup
	}
	return nil
}
