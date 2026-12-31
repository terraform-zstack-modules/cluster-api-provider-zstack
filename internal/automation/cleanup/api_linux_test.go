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

package cleanup

import (
	"context"
	"testing"

	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

// Only the platform creation claims are fixtures. Both publishers use the
// same API server for the Secret and Kubernetes enforces resourceVersion.
type competingWriter struct {
	client.Client
	claims   client.Reader
	compete  func() error
	conflict bool
}

func (w *competingWriter) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*core.Secret); ok {
		return w.Client.Get(ctx, key, obj, opts...)
	}
	return w.claims.Get(ctx, key, obj, opts...)
}

func (w *competingWriter) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	if w.compete != nil {
		publish := w.compete
		w.compete = nil
		if err := publish(); err != nil {
			return err
		}
	}
	err := w.Client.Update(ctx, obj, opts...)
	w.conflict = w.conflict || apierrors.IsConflict(err)
	return err
}

func TestSecretConflictPreservesBothMachines(t *testing.T) {
	env := envtest.Environment{UseExistingCluster: new(false)}
	cfg, err := env.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := env.Stop(); err != nil {
			t.Error(err)
		}
	})
	api, err := client.New(cfg, client.Options{})
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t)
	ctx := t.Context()
	if err := api.Create(ctx, &core.Namespace{ObjectMeta: meta.ObjectMeta{Name: f.Namespace}}); err != nil {
		t.Fatal(err)
	}
	secret := &core.Secret{ObjectMeta: meta.ObjectMeta{Name: SecretName, Namespace: f.Namespace}, Type: core.SecretTypeOpaque}
	if err := api.Create(ctx, secret); err != nil {
		t.Fatal(err)
	}
	w := &competingWriter{Client: api, claims: f.API}
	f.API, f.SecretUID = w, secret.UID
	w.compete = func() error { return f.publish(ctx, f.targets[1], f.measure(102, nil)) }
	if err := f.publish(ctx, f.targets[0], f.measure(101, nil)); err != nil {
		t.Fatal(err)
	}
	if !w.conflict {
		t.Fatal("expected a stale resourceVersion rejection")
	}
	for _, target := range f.targets {
		pair := f.read(t, target)
		if !f.Check(target)(ctx, pair) || pair.Grant.Ref.Delivery != target.Subject.Delivery {
			t.Fatal("conflict recovery lost a machine")
		}
	}
}
