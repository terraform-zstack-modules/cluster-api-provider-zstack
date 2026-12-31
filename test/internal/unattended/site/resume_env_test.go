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
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

// Exercise the real API server's timeout framing, controller-runtime's
// selector serialization and a write occurring between watch requests.
func TestTimeoutKeepsOriginalCursor(t *testing.T) {
	env := envtest.Environment{UseExistingCluster: new(false)}
	cfg, err := env.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := env.Stop(); err != nil {
			t.Error(err)
		}
	}()
	// The watch completion proof counts JSON frames, including for core ConfigMaps.
	cfg.ContentType = runtime.ContentTypeJSON
	cfg.AcceptContentTypes = runtime.ContentTypeJSON
	hc, err := rest.HTTPClientFor(cfg)
	if err != nil {
		t.Fatal(err)
	}
	hc.Transport = recordingTransport{hc.Transport}
	scheme := runtime.NewScheme()
	if err := core.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	api, err := client.NewWithWatch(cfg, client.Options{Scheme: scheme, HTTPClient: hc})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	opts := []client.ListOption{client.InNamespace("default"), client.MatchingFields{"metadata.name": "trace"}}
	var cms core.ConfigMapList
	if err := api.List(ctx, &cms, opts...); err != nil {
		t.Fatal(err)
	}
	cursor := versionWatch{stream: "gateway", rv: cms.ResourceVersion, open: func(ctx context.Context, rv string) (watch.Interface, error) {
		seconds := int64(2)
		return api.Watch(ctx, &core.ConfigMapList{}, append(opts, &client.ListOptions{Raw: &meta.ListOptions{ResourceVersion: rv, AllowWatchBookmarks: true, TimeoutSeconds: &seconds}})...)
	}}
	if cursor.start(ctx) != nil {
		t.Fatal("watch")
	}
	defer func() { cursor.Stop() }()
	cm := &core.ConfigMap{ObjectMeta: meta.ObjectMeta{Name: "trace", Namespace: "default"}}
	if err := api.Create(ctx, cm); err != nil {
		t.Fatal(err)
	}
	for _, want := range []watch.EventType{watch.Added, watch.Modified} {
		event, ok := nextDataEvent(t, ctx, &cursor)
		if !ok || cursor.consume(ctx, event, ok, func(e watch.Event) error {
			got, valid := e.Object.(*core.ConfigMap)
			if e.Type != want || !valid || cm.UID != got.UID || cm.ResourceVersion != got.ResourceVersion {
				return ErrChanged
			}
			return nil
		}) != nil {
			t.Fatal("missing", want)
		}
		if want == watch.Modified {
			return
		}
		event, ok = nextDataEvent(t, ctx, &cursor)
		if ok {
			t.Fatal("unexpected event")
		}
		cm.Data = map[string]string{"revision": "2"}
		if err := api.Update(ctx, cm); err != nil {
			t.Fatal(err)
		}
		if err := cursor.consume(ctx, event, ok, nil); err != nil {
			t.Fatal("normal watch timeout rejected")
		}
	}
}

func nextDataEvent(t *testing.T, ctx context.Context, cursor *versionWatch) (watch.Event, bool) {
	t.Helper()
	for {
		event, ok := <-cursor.ResultChan()
		if !ok || event.Type != watch.Bookmark {
			return event, ok
		}
		if err := cursor.consume(ctx, event, true, nil); err != nil {
			t.Fatal("invalid bookmark", err)
		}
	}
}
