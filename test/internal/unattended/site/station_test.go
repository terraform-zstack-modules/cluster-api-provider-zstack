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
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	u "github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/unattended"
)

func private(t *testing.T) (string, *os.Root) {
	t.Helper()
	d := t.TempDir()
	if os.Chmod(d, 0700) != nil {
		t.Fatal("chmod")
	}
	x, err := openPrivate(d)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = x.Close() })
	return d, x
}

func putJSON(t *testing.T, x *os.Root, name string, obj any) {
	t.Helper()
	b, err := json.Marshal(obj)
	if err != nil || publish(x, name, b) != nil {
		t.Fatal("could not publish", name)
	}
}

func TestStation(t *testing.T) {
	_, a := private(t)
	_, x := private(t)
	s := station{a, x}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	l := u.Ledger{Plan: fixturePlan()}
	p := l.Checkpoint()
	putJSON(t, x, "checkpoint.json", p)
	putJSON(t, a, "ledger.json", l)
	id := "10000000-0000-4000-b000-000000000002"
	if s.Reserve(ctx, p, id) != nil || s.Reserve(ctx, p, id) == nil {
		t.Fatal("reservation")
	}
	r := recorder{}
	failed, err := r.Capture(ctx, id, Milestone{}, ErrObservation)
	if err != nil {
		t.Fatal(err)
	}
	putJSON(t, x, id+".attempt.json", failed)
	for _, b := range [][]byte{[]byte("retained"), []byte(id)} {
		if publish(x, u.Digest(b)[7:]+".origin", b) != nil {
			t.Fatal("origin")
		}
	}
	row, err := s.Capture(ctx, id, Milestone{}, ErrObservation)
	if err != nil {
		t.Fatal(err)
	}
	cp, err := l.Append(p, row)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	run := u.Run{Ledger: raw, Checkpoint: cp}
	if !errors.Is(s.Commit(ctx, p, "other", run), ErrUnconfirmed) {
		t.Fatal("wrong reservation")
	}
	// A lost acknowledgement must keep the checkpoint locked, including after restart.
	short, stop := context.WithTimeout(ctx, 20*time.Millisecond)
	defer stop()
	if s.Commit(short, p, id, run) == nil {
		t.Fatal("unacknowledged head")
	}
	current, err := s.Read(ctx)
	if err != nil || current.Checkpoint != p || s.Reserve(ctx, p, id) == nil {
		t.Fatal("lost checkpoint")
	}
	if _, err = u.Verify(current, "cloud"); !errors.Is(err, u.ErrLedger) {
		t.Fatal("unexpected replay")
	}
}

func TestReaderChannel(t *testing.T) {
	for _, tc := range []struct {
		body string
		want error
	}{
		{"echo audit >&3; echo AccessDenied >&2;exit 3", delivery.ErrAccessDenied},
		{"echo audit >&3; echo AccessUnavailable >&2;exit 1", ErrObservation},
		{"echo audit >&3; echo disclosure;echo AccessDenied >&2;exit 3", ErrObservation},
		{"echo AccessDenied >&2;exit 3", ErrObservation},
	} {
		path, x := private(t)
		const id = "test"
		if x.Mkdir(id+".reader", 0700) != nil {
			t.Fatal("reader dir")
		}
		script := []byte("#!/bin/sh\n" + tc.body + "\n")
		reader := filepath.Join(path, "reader")
		if os.WriteFile(reader, script, 0700) != nil {
			t.Fatal("reader")
		}
		c := Command{Reader: reader, Exchange: path, ReaderDigest: u.Digest(script)}
		var out output
		d := c.download(x, id, false)
		err := d(t.Context(), delivery.AccessRequest{}, &out)
		if !errors.Is(err, tc.want) || len(out.data) != 0 || !errors.Is(d(t.Context(), delivery.AccessRequest{}, &out), ErrObservation) {
			t.Fatal("channel", err)
		}
	}
}

type sent int

func (s *sent) RoundTrip(*http.Request) (*http.Response, error) {
	(*s)++
	return nil, context.DeadlineExceeded
}
func TestSingleDispatch(t *testing.T) {
	var observed sent
	tr := singleSend{underlying: &observed}
	tr.key.Namespace = testTenant
	tr.key.Name = "request"
	url := "https://station.invalid/apis/infrastructure.cluster.x-k8s.io/v1alpha1/namespaces/tenant/zstackclusterrequests"
	req := httptest.NewRequestWithContext(once(t.Context()), http.MethodPost, url, nil)
	if _, err := tr.RoundTrip(req); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("first dispatch")
	}
	again := req.Clone(req.Context())
	for _, r := range []*http.Request{again, req.Clone(t.Context()), httptest.NewRequestWithContext(once(t.Context()), http.MethodPost, url+"/other", nil)} {
		if _, err := tr.RoundTrip(r); !errors.Is(err, ErrUnconfirmed) {
			t.Fatal("replay accepted")
		}
	}
	if observed != 1 {
		t.Fatal("repeated dispatch")
	}
}
