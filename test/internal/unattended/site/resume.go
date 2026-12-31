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
	"bytes"
	"context"
	"io"
	"net/http"
	"reflect"
	"sync/atomic"
	"time"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
)

// A closed ResultChan alone cannot distinguish a normal watch timeout from
// transport loss, truncation or a decoder error. Require a complete HTTP
// response and exactly one consumed event per JSON frame before resuming.
type watchKey struct{}
type completion struct {
	rv       string
	opened   atomic.Bool
	complete atomic.Bool
	frames   int
}

type framedBody struct {
	io.ReadCloser
	state    *completion
	boundary bool
}

func (b *framedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		b.boundary = p[n-1] == '\n'
		b.state.frames += bytes.Count(p[:n], []byte{'\n'})
	}
	if err == io.EOF && b.boundary {
		b.state.complete.Store(true)
	}
	return n, err
}

func trackResponse(rt http.RoundTripper, r *http.Request) (*http.Response, error) {
	c, ok := r.Context().Value(watchKey{}).(*completion)
	if !ok || r.URL.Query().Get("watch") != "true" {
		return rt.RoundTrip(r)
	}
	if r.URL.Query().Get("resourceVersion") != c.rv || !c.opened.CompareAndSwap(false, true) {
		return nil, ErrObservation
	}
	res, err := rt.RoundTrip(r)
	// An HTTP/1 close-delimited response cannot prove a clean end.
	if err == nil && res.StatusCode == http.StatusOK && (res.ProtoMajor >= 2 || res.ContentLength >= 0 || len(res.TransferEncoding) > 0) {
		res.Body = &framedBody{ReadCloser: res.Body, state: c, boundary: true}
	}
	return res, err
}

type versionWatch struct {
	watch.Interface
	stream   string
	open     func(context.Context, string) (watch.Interface, error)
	rv       string
	state    *completion
	consumed int
}

func (w *versionWatch) start(ctx context.Context) error {
	if ctx.Err() != nil || w.rv == "" || w.rv == "0" {
		return ErrObservation
	}
	w.state = &completion{rv: w.rv}
	w.consumed = 0
	stream, err := w.open(context.WithValue(ctx, watchKey{}, w.state), w.rv)
	if err != nil || stream == nil {
		return ErrObservation
	}
	w.Interface = stream
	return nil
}

func (w *versionWatch) consume(ctx context.Context, event watch.Event, ok bool, process func(watch.Event) error) error {
	if !ok {
		if !w.state.complete.Load() || w.state.frames != w.consumed {
			return ErrObservation
		}
		w.Stop()
		select {
		case <-ctx.Done():
			return ErrObservation
		case <-time.After(time.Second):
			return w.start(ctx)
		}
	}
	obj, valid := event.Object.(client.Object)
	if !valid || event.Type == watch.Error || obj.GetResourceVersion() == "" || obj.GetResourceVersion() == "0" {
		return ErrObservation
	}
	if event.Type == watch.Bookmark {
		if !w.bookmark(obj) {
			return ErrObservation
		}
	} else if err := process(event); err != nil {
		return err
	}
	w.rv = obj.GetResourceVersion()
	w.consumed++
	return nil
}

// A bookmark advances only the cursor for its own stream. It cannot
// supply an action, a receipt or an observation time.
func (w *versionWatch) bookmark(obj client.Object) bool {
	m := meta.ObjectMeta{ResourceVersion: obj.GetResourceVersion()}
	switch x := obj.(type) {
	case *core.ConfigMap:
		return w.stream == "gateway" && reflect.DeepEqual(x, &core.ConfigMap{TypeMeta: x.TypeMeta, ObjectMeta: m})
	case *infra.ZStackMachine:
		return w.stream == "machine" && reflect.DeepEqual(x, &infra.ZStackMachine{TypeMeta: x.TypeMeta, ObjectMeta: m})
	default:
		return false
	}
}
