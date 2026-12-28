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

package zsvirt

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/internal/deliverytest"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/task"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
	"github.com/terraform-zstack-modules/zsphere-sdk-go/pkg/param"
)

const probeText = deliverytest.ProbeText

func guestReport(req c.CreateRequest, data []byte) GuestDelivery {
	return GuestDelivery{Binding: req.Operation.Binding, NetworkID: req.NetworkID, ImageID: req.ImageID,
		CloudID: "zstack", InstanceID: req.Operation.Binding.VMUUID, RenderedInstanceID: req.Operation.Binding.VMUUID, Bytes: len(data), Digest: sha256.Sum256(data), Isolated: true}
}

func TestZSvirtBootstrapDelivery(t *testing.T) {
	for _, tc := range []struct {
		name            string
		replay, expired bool
		want            error
	}{
		{"valid", false, false, nil}, {"replayed reference", true, false, vm.ErrBootstrapOwner}, {"expired", false, true, vm.ErrBootstrapExpired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture()
			f.profile.MaxBootstrapBytes = len(probeText)
			req := f.request()
			source, key := deliverytest.Source(t, req.Operation.Binding, tc.replay)
			if tc.expired {
				source.Issuer = func(_ context.Context, v vm.BootstrapVersion) (*vm.BootstrapDeadline, error) {
					return &vm.BootstrapDeadline{Version: v, ExpiresAt: time.Unix(1, 0)}, nil
				}
			}
			f.extra = func(w http.ResponseWriter, r *http.Request) {
				var input param.CreateVmInstanceParam
				if r.URL.Path != api+vmPath || r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&input) != nil || len(input.SystemTags) != 1 ||
					input.Params.ResourceUuid == nil || *input.Params.ResourceUuid != machineID {
					t.Error("malformed create")
					return
				}
				encoded, ok := strings.CutPrefix(input.SystemTags[0], "userdata::")
				data, err := base64.StdEncoding.Strict().DecodeString(encoded)
				if !ok || err != nil || sha256.Sum256(data) != sha256.Sum256([]byte(probeText)) || encoded != base64.StdEncoding.EncodeToString(data) {
					t.Error("guest bytes differ after one decode")
				}
				_, _ = fmt.Fprintf(w, `{"inventory":{"uuid":%q}}`, machineID)
			}
			f.run(t, func(ctx context.Context, s c.Compute) {
				caps, reason := s.Capabilities(ctx, req.Operation.Binding.Scope, networkID)
				if reason != c.NoFailure {
					t.Fatal("fixture authorization")
				}
				err := source.WithBootstrap(ctx, req.Operation, key, caps, func(data c.Bootstrap, _ vm.BootstrapValidity) {
					req.Bootstrap = data
					if s.CreateVM(ctx, req).Outcome() != c.Completed {
						t.Error("create not confirmed")
					}
				})
				if err != tc.want {
					t.Error("unexpected admission result")
				}
			})
			expected := int32(0)
			if tc.want == nil {
				expected = 1
			}
			if f.writes.Load() != expected {
				t.Fatal("wrong submission count")
			}
		})
	}
}

func TestZSvirtProof(t *testing.T) {
	req := newFixture().request()
	req.Bootstrap = c.NewBootstrap([]byte(probeText))
	b := req.Operation.Binding
	observed := []c.Instance{{Binding: b, Protected: true, State: c.Present}}
	guest := guestReport(req, []byte(probeText))
	proof, why := VerifyUserData(req, observed, guest)
	if why != "" || !proof.Covers(b.Scope, networkID, imageID, len(probeText)) {
		t.Fatal("cannot verify isolated marker")
	}
	cloud := b.Scope
	cloud.Platform = c.Cloud
	if proof.Covers(cloud, networkID, imageID, 1) || proof.Covers(b.Scope, networkID, imageID, len(probeText)+1) {
		t.Fatal("proof escaped scope")
	}
	for _, tc := range []struct {
		name   string
		change func(*GuestDelivery)
		reason DeliveryFailure
	}{
		{"truncated", func(g *GuestDelivery) { g.Bytes-- }, TruncatedData},
		{"substitution", func(g *GuestDelivery) { g.Digest[0] ^= 1 }, ChangedData},
		{"foreign VM", func(g *GuestDelivery) { g.InstanceID = otherID }, UntrustedIdentity},
		{"foreign rendering", func(g *GuestDelivery) { g.RenderedInstanceID = otherID }, UntrustedIdentity},
		{"unverified isolation", func(g *GuestDelivery) { g.Isolated = false }, MissingEvidence},
	} {
		g := guest
		tc.change(&g)
		p, r := VerifyUserData(req, observed, g)
		if r != tc.reason || p.Covers(b.Scope, networkID, imageID, 1) {
			t.Error(tc.name)
		}
	}
	req.Operation.Binding.Scope = cloud
	guest.Binding.Scope = cloud
	observed[0].Binding.Scope = cloud
	if _, r := VerifyUserData(req, observed, guest); r != MissingEvidence {
		t.Error("accepted Cloud evidence")
	}
}

func TestUserDataRestricted(t *testing.T) {
	f := newFixture()
	req := f.request()
	req.Bootstrap = c.NewBootstrap([]byte(probeText))
	f.profile.MaxBootstrapBytes = len(probeText)
	f.extra = func(w http.ResponseWriter, r *http.Request) {
		checkCreate(t, r, req)
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprint(w, `{"error":{"code":"PERMISSION.1000","details":"inert-tag-diagnostic"}}`)
	}
	f.run(t, func(ctx context.Context, s c.Compute) {
		if _, reason := s.Capabilities(ctx, req.Operation.Binding.Scope, networkID); reason != c.NoFailure {
			t.Fatal("preflight")
		}
		receipt := s.CreateVM(ctx, req)
		o := task.Begin(task.Intent{Operation: req.Operation}, receipt, time.Now())
		if o.Phase() != task.Blocked || o.Reason() != c.PermissionDenied || f.writes.Load() != 1 ||
			strings.Contains(fmt.Sprint(receipt), "inert-tag-diagnostic") {
			t.Error("restricted channel did not fail closed")
		}
	})
}
