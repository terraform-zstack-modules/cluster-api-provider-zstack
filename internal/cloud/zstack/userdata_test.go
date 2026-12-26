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

package zstack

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

	"github.com/zstackio/zstack-sdk-go-v2/pkg/param"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

const probeText = "## template: jinja\n#cloud-config\n# {{ v1.instance_id }} \u2603\r\n"

func guestReport(req c.CreateRequest, data []byte) GuestDelivery {
	return GuestDelivery{Binding: req.Operation.Binding, NetworkID: req.NetworkID, ImageID: req.ImageID,
		CloudID: "zstack", InstanceID: req.Operation.Binding.VMUUID, RenderedInstanceID: req.Operation.Binding.VMUUID, Bytes: len(data), Digest: sha256.Sum256(data), Isolated: true}
}

func TestDeliveryEvidence(t *testing.T) {
	req := newFixture().request()
	req.Bootstrap = c.NewBootstrap([]byte(probeText))
	b := req.Operation.Binding
	vmRecord := c.Instance{Binding: b, Protected: true, State: c.Present}
	complete := guestReport(req, []byte(probeText))
	for _, tc := range []struct {
		name   string
		modify func(*GuestDelivery, *c.Instance)
		want   DeliveryFailure
	}{
		{"match", func(*GuestDelivery, *c.Instance) {}, ""},
		{"isolation unknown", func(g *GuestDelivery, _ *c.Instance) { g.Isolated = false }, MissingEvidence},
		{"missing digest", func(g *GuestDelivery, _ *c.Instance) { g.Digest = [sha256.Size]byte{} }, MissingEvidence},
		{"wrong datasource", func(g *GuestDelivery, _ *c.Instance) { g.CloudID = "nocloud" }, UntrustedIdentity},
		{"template mismatch", func(g *GuestDelivery, _ *c.Instance) { g.RenderedInstanceID = otherID }, UntrustedIdentity},
		{"metadata missing", func(g *GuestDelivery, _ *c.Instance) { g.InstanceID = "" }, UntrustedIdentity},
		{"foreign guest", func(g *GuestDelivery, _ *c.Instance) { g.InstanceID = otherID }, UntrustedIdentity},
		{"different machine", func(g *GuestDelivery, _ *c.Instance) { g.Binding.MachineUID = "foreign-worker" }, UntrustedIdentity},
		{"different connection", func(g *GuestDelivery, _ *c.Instance) { g.Binding.Scope.ConnectionID = "foreign-connection" }, UntrustedIdentity},
		{"different image", func(g *GuestDelivery, _ *c.Instance) { g.ImageID = otherID }, UntrustedIdentity},
		{"different network", func(g *GuestDelivery, _ *c.Instance) { g.NetworkID = otherID }, UntrustedIdentity},
		{"unprotected", func(_ *GuestDelivery, i *c.Instance) { i.Protected = false }, UntrustedIdentity},
		{"foreign platform VM", func(_ *GuestDelivery, i *c.Instance) { i.Binding.VMUUID = otherID }, UntrustedIdentity},
		{"retired", func(_ *GuestDelivery, i *c.Instance) { i.State = c.InRecycleBin }, UntrustedIdentity},
		{"truncated", func(g *GuestDelivery, _ *c.Instance) { *g = guestReport(req, []byte(probeText[:5])) }, TruncatedData},
		{"byte substitution", func(g *GuestDelivery, _ *c.Instance) { g.Digest[0] ^= 1 }, ChangedData},
		{"double encoding", func(g *GuestDelivery, _ *c.Instance) {
			*g = guestReport(req, []byte(base64.StdEncoding.EncodeToString([]byte(probeText))))
		}, ChangedData},
	} {
		t.Run(tc.name, func(t *testing.T) {
			guest, instance := complete, vmRecord
			tc.modify(&guest, &instance)
			proof, reason := VerifyUserData(req, []c.Instance{instance}, guest)
			if reason != tc.want || proof.Covers(b.Scope, networkID, imageID, len(probeText)) != (tc.want == "") {
				t.Fatal("unexpected delivery classification")
			}
			foreign := b.Scope
			foreign.Project = "foreign-project"
			if proof.Covers(foreign, networkID, imageID, 1) || proof.Covers(b.Scope, otherID, imageID, 1) || proof.Covers(b.Scope, networkID, otherID, 1) ||
				proof.Covers(b.Scope, networkID, imageID, len(probeText)+1) {
				t.Fatal("evidence escaped tested scope")
			}
		})
	}
	for _, instances := range [][]c.Instance{nil, {vmRecord, vmRecord}} {
		if _, reason := VerifyUserData(req, instances, complete); reason != UntrustedIdentity {
			t.Fatal("accepted ambiguous VM")
		}
	}
	report, err := json.Marshal(complete)
	if err != nil || string(report) != "{}" || fmt.Sprintf("%v %#v", complete, complete) != "[redacted] [redacted]" {
		t.Fatal("guest data escaped")
	}
}

// Model the Machine -> KubeadmConfig -> Secret chain. In the replay case
// Machine B references the genuine config and data of A, without swapping
// the owner. The original source must prevent entry into the Cloud adapter.
func deliverySource(t *testing.T, b c.Binding, replay bool) (vm.BootstrapSource, client.ObjectKey) {
	t.Helper()
	scheme := runtime.NewScheme()
	if corev1.AddToScheme(scheme) != nil || clusterv1.AddToScheme(scheme) != nil {
		t.Fatal("scheme")
	}
	ns := b.Scope.Namespace
	cluster := &clusterv1.Cluster{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "sample", UID: types.UID(b.ClusterUID)}}
	const configName = "marker-config"
	machine := &clusterv1.Machine{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: workerName, UID: types.UID(b.MachineUID)}}
	machine.Spec.ClusterName = cluster.Name
	machine.Spec.Bootstrap = clusterv1.Bootstrap{ConfigRef: clusterv1.ContractVersionedObjectReference{
		APIGroup: "bootstrap.cluster.x-k8s.io", Kind: "KubeadmConfig", Name: configName}, DataSecretName: new(configName)}
	owner := metav1.NewControllerRef(machine, clusterv1.GroupVersion.WithKind("Machine"))
	if replay {
		owner.UID = "other-worker"
	}
	config := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "bootstrap.cluster.x-k8s.io/v1beta2", "kind": "KubeadmConfig",
		"status": map[string]any{"initialization": map[string]any{"dataSecretCreated": true}, "dataSecretName": configName},
	}}
	config.SetNamespace(ns)
	config.SetName(configName)
	config.SetUID("config-uid")
	config.SetOwnerReferences([]metav1.OwnerReference{*owner})
	labels := map[string]string{clusterv1.ClusterNameLabel: cluster.Name}
	config.SetLabels(labels)
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: configName, UID: "marker-secret", ResourceVersion: "1", Labels: labels,
		OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(config, config.GroupVersionKind())}},
		Type: clusterv1.ClusterSecretType, Data: map[string][]byte{"value": []byte(probeText)}}
	reader := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cluster, machine, config, secret).Build()
	return vm.BootstrapSource{Reader: reader}, client.ObjectKeyFromObject(machine)
}

func TestCloudBootstrapDelivery(t *testing.T) {
	for _, tc := range []struct {
		name            string
		replay, expired bool
		want            error
	}{
		{"valid", false, false, nil}, {"replayed reference", true, false, vm.ErrBootstrapOwner}, {"expired", false, true, vm.ErrBootstrapExpired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture()
			req := f.request()
			source, key := deliverySource(t, req.Operation.Binding, tc.replay)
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
