//go:build unattended_envtest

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
	"testing"
	"time"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

// Deliberately omit the mutating webhook. A persisted but ownerless
// request must never cause a second create, access or scaling action.
func TestUnownedRequest(t *testing.T) {
	env := envtest.Environment{UseExistingCluster: new(false), ErrorIfCRDPathMissing: true, CRDDirectoryPaths: []string{"../../../../config/crd/bases"}}
	cfg, err := env.Start()
	if err != nil {
		t.Fatal("start isolated envtest")
	}
	defer func() {
		if env.Stop() != nil {
			t.Error("stop envtest")
		}
	}()
	scheme := runtime.NewScheme()
	if infra.AddToScheme(scheme) != nil {
		t.Fatal("scheme")
	}
	key := client.ObjectKey{Namespace: "default", Name: "ownerless"}
	hc, err := rest.HTTPClientFor(cfg)
	if err != nil {
		t.Fatal("transport")
	}
	hc.Transport = singleSend{underlying: hc.Transport, key: key}
	api, err := client.New(cfg, client.Options{Scheme: scheme, HTTPClient: hc})
	if err != nil {
		t.Fatal("client")
	}
	j := Journey{Actor: api, Key: key, Spec: infra.ZStackClusterRequestSpec{IdentityRef: testTenant, PolicyRef: testPolicy, KubernetesVersion: testVersion, ControlPlaneReplicas: 1, WorkerReplicas: 2}, Inspect: func(context.Context, Milestone) error { t.Fatal("unexpected inspect"); return nil }}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	m, err := j.Execute(ctx)
	var latest infra.ZStackClusterRequest
	if !errors.Is(err, ErrChanged) || m.Request == "" || api.Get(ctx, j.Key, &latest) != nil || latest.UID != m.Request || latest.Generation != 1 || latest.Spec != j.Spec {
		t.Fatal("ownerless not fenced", err)
	}
	if _, err := j.Execute(ctx); !errors.Is(err, ErrUnconfirmed) {
		t.Fatal("preexisting request adopted")
	}
}
