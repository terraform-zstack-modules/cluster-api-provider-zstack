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
	"errors"
	"io"
	"testing"
	"time"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	u "github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/unattended"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func TestForeignDisclosureBlocksScale(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	a := &actor{}
	j := Journey{Actor: a, Key: client.ObjectKey{Namespace: testTenant, Name: "unit"}, Spec: infra.ZStackClusterRequestSpec{IdentityRef: "identity", PolicyRef: testPolicy, ControlPlaneReplicas: 1, WorkerReplicas: 2, KubernetesVersion: testVersion}, Inspect: func(context.Context, Milestone) error { return nil }}
	var denied bool
	_, err := Normal(ctx, j, func(context.Context, Milestone) (Access, error) {
		return Access{Server: "https://192.0.2.10:6443", CASHA256: u.Digest([]byte("test-ca")), SystemUID: "system", Project: testProject,
			Owner: func(context.Context, delivery.AccessRequest, io.Writer) error {
				t.Fatal("owner read after disclosure")
				return nil
			},
			Foreign: func(_ context.Context, r delivery.AccessRequest, out io.Writer) error {
				denied = r.Tenant == testTenant && r.Namespace == r.Tenant && r.ClusterUID == testCluster && r.Project == testProject && r.Kind == "workload"
				_, _ = out.Write([]byte("test-only"))
				return delivery.ErrAccessDenied
			}}, nil
	})
	if !denied || !errors.Is(err, ErrObservation) || len(a.actions) != 1 {
		t.Fatal("foreign disclosure was not fenced")
	}
}
func TestNoNetworkForInvalidConfig(t *testing.T) {
	a := Access{Server: "https://192.0.2.10:6443", CASHA256: u.Digest([]byte("test-ca")), SystemUID: "system", Project: testProject}
	a.Foreign = func(context.Context, delivery.AccessRequest, io.Writer) error { return delivery.ErrAccessDenied }
	m := Milestone{Workers: 2, Cluster: testCluster, Request: testOriginal}
	for _, content := range []string{"", "{}", "{invalid", `{"apiVersion":"v1","kind":"Config","unknown":true}`} {
		a.Owner = func(_ context.Context, _ delivery.AccessRequest, out io.Writer) error {
			_, err := out.Write([]byte(content))
			return err
		}
		if !errors.Is(a.Check(t.Context(), m), ErrObservation) {
			t.Fatal("invalid config accepted")
		}
	}
}
