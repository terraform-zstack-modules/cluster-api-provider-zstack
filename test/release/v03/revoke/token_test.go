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
	"net/http"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

func TestMetadataOnly(t *testing.T) {
	g := NewWithT(t)
	env := &envtest.Environment{UseExistingCluster: new(false)}
	cfg, e := env.Start()
	g.Expect(e).NotTo(HaveOccurred())
	t.Cleanup(func() {
		if err := env.Stop(); err != nil {
			t.Error(err)
		}
	})
	ctx := t.Context()
	admin, err := client.New(cfg, client.Options{})
	g.Expect(err).NotTo(HaveOccurred())
	sample := &core.Secret{ObjectMeta: meta.ObjectMeta{Name: "bootstrap-token-abcdef", Namespace: system},
		Type: core.SecretTypeBootstrapToken, Data: map[string][]byte{}}
	for _, key := range []string{"token-id", "token-secret", "usage-bootstrap-authentication",
		"usage-bootstrap-signing", "expiration"} {
		sample.Data[key] = []byte("synthetic")
	}
	g.Expect(admin.Create(ctx, sample, client.FieldOwner("kubeadm"))).To(Succeed())
	before := time.Now().Add(-time.Minute)
	var pinned token
	run := func(name string, fn func(*http.Client)) {
		t.Helper()
		err := loan(ctx, cfg, name, func(_ client.Client, h *http.Client) error {
			fn(h)
			return nil
		})
		g.Expect(err).NotTo(HaveOccurred())
	}
	run("", func(h *http.Client) {
		var list []meta.PartialObjectMetadata
		g.Eventually(func() error {
			var err error
			list, err = inventory(ctx, h, cfg.Host)
			return err
		}).WithTimeout(6 * time.Second).Should(Succeed())
		g.Expect(list).To(HaveLen(1))
		pinned, err = identify(list[0], before, time.Now())
		g.Expect(err).NotTo(HaveOccurred())
		wrong := list[0].DeepCopy()
		wrong.ManagedFields[0].Manager = "foreign"
		_, err = identify(*wrong, before, time.Now())
		g.Expect(err).To(HaveOccurred())
		g.Expect(remove(ctx, h, cfg.Host, sample.Name, pinned)).To(HaveOccurred())
	})
	run(sample.Name, func(h *http.Client) {
		wrong := pinned
		wrong.Version = "1"
		g.Expect(remove(ctx, h, cfg.Host, sample.Name, wrong)).To(HaveOccurred())
		g.Eventually(func() error { return remove(ctx, h, cfg.Host, sample.Name, pinned) }).
			WithTimeout(6 * time.Second).Should(Succeed())
		list, err := inventory(ctx, h, cfg.Host)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(list).To(BeEmpty())
	})
}
