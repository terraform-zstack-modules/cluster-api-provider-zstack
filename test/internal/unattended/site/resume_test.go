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
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
	kube "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"
)

type recordingTransport struct{ http.RoundTripper }

func (w recordingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return trackResponse(w.RoundTripper, r)
}

func TestResumeFromExactWatchVersion(t *testing.T) {
	const expiredVersion = "expired"
	const bookmark = "bookmark"
	const emptyEOF = "empty"
	const frame = `{"type":"MODIFIED","object":{"kind":"ConfigMap","apiVersion":"v1","metadata":{"name":"capz-member-evidence","resourceVersion":"42"}}}` + "\n"
	for mode, success := range map[string]bool{"normal": true, expiredVersion: false, "transport": false, "partial": false, "gone": false, emptyEOF: true, bookmark: true} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			started := time.Now()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := calls.Add(1)
				want := "41"
				if n > 1 && mode != emptyEOF {
					want = "42"
				}
				q := r.URL.Query()
				if q.Get("watch") != "true" || q.Get("resourceVersion") != want || q.Get("fieldSelector") != "metadata.name=capz-member-evidence" || n > 2 {
					t.Error("unexpected watch cursor or selector")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				if n == 2 {
					if mode == emptyEOF && time.Since(started) < time.Second {
						t.Error("immediate retry")
					}
					if mode == expiredVersion {
						w.WriteHeader(http.StatusGone)
						return
					}
					_, _ = io.WriteString(w, `{"type":"MODIFIED","object":{"kind":"ConfigMap","apiVersion":"v1","metadata":{"name":"capz-member-evidence","resourceVersion":"43"}}}`+"\n")
					return
				}
				switch mode {
				case "gone":
					_, _ = io.WriteString(w, `{"type":"ERROR","object":{"kind":"Status","apiVersion":"v1","reason":"Expired","code":410}}`+"\n")
				case "transport":
					w.Header().Set("Content-Length", "600")
					_, _ = io.WriteString(w, frame)
				case "partial":
					_, _ = io.WriteString(w, frame+`{"type":`)
				case bookmark:
					_, _ = io.WriteString(w, `{"type":"BOOKMARK","object":{"kind":"ConfigMap","apiVersion":"v1","metadata":{"resourceVersion":"42"}}}`+"\n")
				case emptyEOF:
					w.WriteHeader(http.StatusOK)
				default:
					_, _ = io.WriteString(w, frame)
				}
			}))
			defer server.Close()
			cli, err := kube.NewForConfig(&rest.Config{Host: server.URL, WrapTransport: func(rt http.RoundTripper) http.RoundTripper { return recordingTransport{rt} }})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			cursor := versionWatch{stream: "gateway", rv: "41", open: func(ctx context.Context, rv string) (watch.Interface, error) {
				return cli.ConfigMaps("system").Watch(ctx, meta.ListOptions{ResourceVersion: rv, FieldSelector: "metadata.name=capz-member-evidence"})
			}}
			if cursor.start(ctx) != nil {
				t.Fatal("start")
			}
			defer func() { cursor.Stop() }()
			latest := ""
			for {
				select {
				case <-ctx.Done():
					t.Fatal("watch timeout")
				case e, ok := <-cursor.ResultChan():
					result := cursor.consume(ctx, e, ok, func(e watch.Event) error {
						cm, valid := e.Object.(*core.ConfigMap)
						if !valid || e.Type != watch.Modified {
							return ErrObservation
						}
						latest = cm.ResourceVersion
						return nil
					})
					if result != nil || latest == "43" {
						if (result == nil) != success || (calls.Load() == 2) != (success || mode == expiredVersion) {
							t.Fatalf("cursor %s calls %d result %v", latest, calls.Load(), result)
						}
						return
					}
				}
			}
		})
	}
}

func TestWatchConflictStopsObservation(t *testing.T) {
	_, source := private(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	run := &observationRun{observer: observer{source: source}, boot: Boot{Attempt: "unit"}}
	v := visibility{run: run}
	stream := watch.NewRaceFreeFake()
	a := versionWatch{Interface: stream, stream: "gateway", rv: "41"}
	b := versionWatch{Interface: watch.NewRaceFreeFake(), stream: "machine", rv: "51"}
	cm := &core.ConfigMap{ObjectMeta: meta.ObjectMeta{ResourceVersion: "42"}}
	if !a.bookmark(cm) || b.bookmark(cm) {
		t.Fatal("bookmark scope")
	}
	cm.Data = map[string]string{"unexpected": "payload"}
	stream.Action(watch.Bookmark, cm)
	if v.follow(ctx, cancel, &a, &b) != ErrObservation || ctx.Err() == nil || !run.cleanup.broken || a.rv != "41" || len(run.actions) != 0 {
		t.Fatal("invalid bookmark advanced observation")
	}
	if _, err := source.Lstat("unit.watch-failed.json"); err != nil {
		t.Fatal(err)
	}
}
