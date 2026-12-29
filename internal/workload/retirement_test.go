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

package workload

import (
	"context"
	"net/netip"
	"testing"

	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func TestRetiringManagementRead(t *testing.T) {
	f := apiFixture(t, nil)
	now := meta.Now()
	for _, o := range []client.Object{&f.owner, &f.infra, &f.kcp} {
		o.SetFinalizers([]string{"test.example/finalizer"})
		o.SetDeletionTimestamp(&now)
	}
	f.owner.Spec.ControlPlaneEndpoint.Port = 6443
	pin := AccessPin{SecretUID: f.secret.UID, KCPUID: f.kcp.UID, SystemUID: "workload", ManagementUID: "management"}
	r := f.reader(t)
	ctx := t.Context()
	check := func(context.Context) error { return nil }
	if raw, err := r.loadPinned(ctx, &f.owner, &f.infra, pin, check); err != nil || len(raw) == 0 {
		t.Fatal("original retirement grant rejected")
	} else {
		clear(raw)
	}
	assertDenied := func(r Reader, p AccessPin, auth func(context.Context) error) {
		t.Helper()
		if raw, err := r.loadPinned(ctx, &f.owner, &f.infra, p, auth); err != ErrUnavailable || len(raw) != 0 {
			t.Fatal("read accepted outside original grant")
		}
	}
	assertDenied(r, pin, nil)
	assertDenied(r, pin, func(context.Context) error { return ErrUnavailable })
	other := pin
	other.SecretUID = "changed"
	assertDenied(r, other, check)
	other = pin
	other.KCPUID = "changed"
	assertDenied(r, other, check)
	send := func([]byte) error { t.Fatal("credentials escaped"); return nil }
	ip := netip.MustParseAddr("10.1.2.3")
	if r.Deliver(ctx, &f.owner, &f.infra, pin, send) != ErrUnavailable ||
		r.DeliverAt(ctx, &f.owner, &f.infra, pin, ip, send) != ErrUnavailable ||
		r.DeliverRetiring(ctx, &f.owner, &f.infra, pin, ip, nil, send) != ErrUnavailable ||
		r.DeliverRetiring(ctx, &f.owner, &f.infra, pin, netip.MustParseAddr("127.0.0.1"), check, send) != ErrUnavailable {
		t.Fatal("missing cancellation or invalid private route accepted")
	}
	f.secret.SetFinalizers([]string{"test.example/finalizer"})
	f.secret.SetDeletionTimestamp(&now)
	assertDenied(f.reader(t), pin, check)
}
