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
package vm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

const (
	sentinel = "synthetic-bootstrap-marker"
	content  = "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\n" +
		"Content-Type: text/cloud-config\r\n\r\n## template: jinja\n#cloud-config\n" +
		"name: '{{ ds.meta_data.local_hostname }}'\n# " + sentinel + "\n# 测试\r\n--x--\r\n"
	team       = "team-a"
	otherTeam  = "team-b"
	configName = "worker-bootstrap"
)

type bootstrapFixture struct {
	client.Reader
	source      BootstrapSource
	key         client.ObjectKey
	op          c.Operation
	caps        c.Capabilities
	machine     clusterv1.Machine
	cluster     clusterv1.Cluster
	config      unstructured.Unstructured
	secret      corev1.Secret
	secretReads int
	deliveries  int
	validity    BootstrapValidity
	readErr     error
}

func newBootstrapFixture() *bootstrapFixture {
	f := &bootstrapFixture{}
	scope := c.Scope{Platform: c.Cloud, Namespace: team, Project: "project-a", ConnectionID: "conn-cloud-01"}
	f.op = c.Operation{Action: c.Create, ID: "create-a", Binding: c.Binding{Scope: scope, MachineUID: "machine-uid", ClusterUID: "cluster-uid", VMUUID: "vm-a"}}
	f.caps = c.Capabilities{Scope: scope, MaxBootstrapBytes: len(content), BootstrapDelivery: c.Allowed, Permissions: map[c.Permission]c.Decision{c.BootstrapDeliver: c.Allowed}}
	f.cluster.ObjectMeta = metav1.ObjectMeta{Name: "demo", Namespace: team, UID: types.UID(f.op.Binding.ClusterUID)}
	f.machine.ObjectMeta = metav1.ObjectMeta{Name: "worker", Namespace: team, UID: types.UID(f.op.Binding.MachineUID)}
	f.machine.Spec.ClusterName = f.cluster.Name
	f.machine.Spec.Bootstrap = clusterv1.Bootstrap{DataSecretName: new(configName), ConfigRef: clusterv1.ContractVersionedObjectReference{
		APIGroup: "bootstrap.cluster.x-k8s.io", Kind: "KubeadmConfig", Name: configName,
	}}
	// CABPK v1.15.1 storeBootstrapData sets these fields. The Secret is
	// controlled by the config, not directly by the Machine.
	f.config.Object = map[string]any{
		"apiVersion": "bootstrap.cluster.x-k8s.io/v1beta2", "kind": "KubeadmConfig",
		"status": map[string]any{"dataSecretName": configName, "initialization": map[string]any{"dataSecretCreated": true}},
	}
	f.config.SetName(configName)
	f.config.SetNamespace(team)
	f.config.SetUID("config-uid")
	f.config.SetLabels(map[string]string{clusterv1.ClusterNameLabel: f.cluster.Name})
	f.config.SetOwnerReferences([]metav1.OwnerReference{*metav1.NewControllerRef(&f.machine, clusterv1.GroupVersion.WithKind("Machine"))})
	f.secret.ObjectMeta = metav1.ObjectMeta{
		Name: configName, Namespace: team, UID: "secret-uid", ResourceVersion: "opaque-revision",
		Labels:            map[string]string{clusterv1.ClusterNameLabel: f.cluster.Name},
		OwnerReferences:   []metav1.OwnerReference{*metav1.NewControllerRef(&f.config, f.config.GroupVersionKind())},
		CreationTimestamp: metav1.NewTime(time.Unix(1, 0)), Annotations: map[string]string{"expires-at": "1970-01-01T00:00:02Z"},
	}
	f.secret.Type = clusterv1.ClusterSecretType
	f.secret.Data = map[string][]byte{"value": []byte(content), "format": []byte("cloud-config"), "other": []byte("not user data")}
	f.key = client.ObjectKeyFromObject(&f.machine)
	f.source = BootstrapSource{Reader: f, Now: func() time.Time { return time.Unix(1000, 0) }}
	return f
}

func (f *bootstrapFixture) Get(_ context.Context, key client.ObjectKey, obj client.Object, _ ...client.GetOption) error {
	if key.Namespace != team {
		return errors.New("unexpected namespace")
	}
	switch dst := obj.(type) {
	case *clusterv1.Machine:
		f.machine.DeepCopyInto(dst)
	case *clusterv1.Cluster:
		f.cluster.DeepCopyInto(dst)
	case *unstructured.Unstructured:
		if dst.GroupVersionKind() != f.config.GroupVersionKind() {
			return errors.New("unexpected external GVK")
		}
		f.config.DeepCopyInto(dst)
	case *corev1.Secret:
		f.secretReads++
		if key.Name != configName {
			return errors.New("unexpected Secret")
		}
		if f.readErr != nil {
			return f.readErr
		}
		f.secret.DeepCopyInto(dst)
	default:
		return errors.New("unexpected read")
	}
	return nil
}

func (f *bootstrapFixture) run(t *testing.T) error {
	t.Helper()
	return f.source.WithBootstrap(t.Context(), f.op, f.key, f.caps, func(data c.Bootstrap, validity BootstrapValidity) {
		f.deliveries++
		f.validity = validity
		if !bytes.Equal(data.Bytes(), []byte(content)) {
			t.Fatal("bootstrap bytes changed")
		}
		encoded, err := json.Marshal(map[string]any{"bootstrap": data})
		if err != nil || string(encoded) != `{"bootstrap":{}}` || strings.Contains(fmt.Sprintf("%v %+v %#v", data, data, data), sentinel) {
			t.Fatal("bootstrap escaped redaction")
		}
	})
}

func TestRawBootstrap(t *testing.T) {
	for _, extra := range []int{0, 1} {
		f := newBootstrapFixture()
		f.caps.MaxBootstrapBytes += extra
		g := NewWithT(t)
		g.Expect(f.run(t)).To(Succeed())
		g.Expect(f.deliveries).To(Equal(1))
		g.Expect(f.validity).To(Equal(ExpiryUnknown))
		g.Expect(f.secretReads).To(Equal(1))
	}
}

func TestBootstrapGuards(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*bootstrapFixture)
		want   error
		reads  int
	}{
		{"different namespace", func(f *bootstrapFixture) { f.key.Namespace = otherTeam }, ErrBootstrapOwner, 0},
		{"different scope", func(f *bootstrapFixture) { f.caps.Scope.Project = "other-project" }, ErrBootstrapOwner, 0},
		{"wrong operation", func(f *bootstrapFixture) { f.op.Action = c.Retire }, ErrBootstrapOwner, 0},
		{"stale cluster", func(f *bootstrapFixture) { f.cluster.UID = "stale-cluster" }, ErrBootstrapOwner, 0},
		{"stale machine", func(f *bootstrapFixture) { f.machine.UID = "old-machine" }, ErrBootstrapOwner, 0},
		{"missing reference", func(f *bootstrapFixture) { f.machine.Spec.Bootstrap.DataSecretName = nil }, ErrBootstrapUnavailable, 0},
		{"other Secret", func(f *bootstrapFixture) { f.machine.Spec.Bootstrap.DataSecretName = new("other-bootstrap") }, ErrBootstrapOwner, 0},
		{"qualified reference", func(f *bootstrapFixture) {
			f.machine.Spec.Bootstrap.DataSecretName = new("team-b/worker-bootstrap")
			f.machine.Spec.Bootstrap.ConfigRef.Name = *f.machine.Spec.Bootstrap.DataSecretName
		}, ErrBootstrapOwner, 0},
		{"another provider", func(f *bootstrapFixture) { f.machine.Spec.Bootstrap.ConfigRef.APIGroup = "example.com" }, ErrBootstrapOwner, 0},
		{"other config namespace", func(f *bootstrapFixture) { f.config.SetNamespace(otherTeam) }, ErrBootstrapOwner, 0},
		{"wrong config owner", func(f *bootstrapFixture) {
			refs := f.config.GetOwnerReferences()
			refs[0].UID = "another-worker"
			f.config.SetOwnerReferences(refs)
		}, ErrBootstrapOwner, 0},
		{"no published data", func(f *bootstrapFixture) { delete(f.config.Object, "status") }, ErrBootstrapOwner, 0},
		{"not ready", func(f *bootstrapFixture) { delete(f.config.Object["status"].(map[string]any), "initialization") }, ErrBootstrapUnavailable, 0},
		{"wrong namespace same Secret", func(f *bootstrapFixture) { f.secret.Namespace = otherTeam }, ErrBootstrapOwner, 1},
		{"wrong Secret owner", func(f *bootstrapFixture) { f.secret.OwnerReferences[0].UID = "wrong-config" }, ErrBootstrapOwner, 1},
		{"direct Machine owner", func(f *bootstrapFixture) { f.secret.OwnerReferences = f.config.GetOwnerReferences() }, ErrBootstrapOwner, 1},
		{"wrong cluster label", func(f *bootstrapFixture) { f.secret.Labels[clusterv1.ClusterNameLabel] = "other-cluster" }, ErrBootstrapOwner, 1},
		{"missing revision", func(f *bootstrapFixture) { f.secret.ResourceVersion = "" }, ErrBootstrapOwner, 1},
		{"wrong Secret type", func(f *bootstrapFixture) { f.secret.Type = corev1.SecretTypeOpaque }, ErrBootstrapOwner, 1},
		{"deleting", func(f *bootstrapFixture) { f.secret.DeletionTimestamp = new(metav1.Now()) }, ErrBootstrapUnavailable, 1},
		{"no value", func(f *bootstrapFixture) { delete(f.secret.Data, "value") }, ErrBootstrapEmpty, 1},
		{"empty value", func(f *bootstrapFixture) { f.secret.Data["value"] = []byte{} }, ErrBootstrapEmpty, 1},
		{"one byte too large", func(f *bootstrapFixture) { f.caps.MaxBootstrapBytes-- }, ErrBootstrapTooLarge, 1},
		{"unknown limit", func(f *bootstrapFixture) { f.caps.MaxBootstrapBytes = 0 }, ErrBootstrapChannel, 0},
		{"permission denied", func(f *bootstrapFixture) { f.caps.Permissions[c.BootstrapDeliver] = c.Denied }, ErrBootstrapChannel, 0},
		{"channel unverified", func(f *bootstrapFixture) { f.caps.BootstrapDelivery = c.Unverified }, ErrBootstrapChannel, 0},
		{"read failure", func(f *bootstrapFixture) { f.readErr = errors.New(sentinel) }, ErrBootstrapUnavailable, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, g := newBootstrapFixture(), NewWithT(t)
			tc.change(f)
			g.Expect(f.run(t)).To(MatchError(tc.want))
			g.Expect(f.deliveries).To(BeZero())
			g.Expect(f.secretReads).To(Equal(tc.reads))
		})
	}
}

func TestIssuerDeadline(t *testing.T) {
	for _, tc := range []struct {
		name  string
		delta time.Duration
		want  error
	}{
		{"before expiry", time.Nanosecond, nil},
		{"at expiry", 0, ErrBootstrapExpired},
		{"expired", -time.Nanosecond, ErrBootstrapExpired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, g := newBootstrapFixture(), NewWithT(t)
			f.source.Issuer = func(_ context.Context, v BootstrapVersion) (*BootstrapDeadline, error) {
				g.Expect(v).To(Equal(BootstrapVersion{MachineUID: f.machine.UID, Secret: client.ObjectKeyFromObject(&f.secret),
					SecretUID: f.secret.UID, ResourceVersion: f.secret.ResourceVersion}))
				return &BootstrapDeadline{Version: v, ExpiresAt: f.source.Now().Add(tc.delta)}, nil
			}
			err := f.run(t)
			if tc.want != nil {
				g.Expect(err).To(MatchError(tc.want))
				g.Expect(f.deliveries).To(BeZero())
			} else {
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(f.deliveries).To(Equal(1))
				g.Expect(f.validity).To(Equal(BeforeDeadline))
			}
		})
	}
}

func TestIssuerEvidence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*bootstrapFixture, *BootstrapDeadline)
		want   error
	}{
		{"other machine", func(_ *bootstrapFixture, d *BootstrapDeadline) { d.Version.MachineUID = "other-machine" }, ErrBootstrapEvidence},
		{"other namespace", func(_ *bootstrapFixture, d *BootstrapDeadline) { d.Version.Secret.Namespace = otherTeam }, ErrBootstrapEvidence},
		{"other secret UID", func(_ *bootstrapFixture, d *BootstrapDeadline) { d.Version.SecretUID = "old-secret" }, ErrBootstrapEvidence},
		{"other revision", func(_ *bootstrapFixture, d *BootstrapDeadline) { d.Version.ResourceVersion = "another-version" }, ErrBootstrapEvidence},
		{"rotation during lookup", func(f *bootstrapFixture, _ *BootstrapDeadline) { f.secret.ResourceVersion = "next" }, ErrBootstrapChanged},
		{"replacement during lookup", func(f *bootstrapFixture, _ *BootstrapDeadline) { f.secret.UID = "new-secret" }, ErrBootstrapChanged},
		{"reference changed", func(f *bootstrapFixture, _ *BootstrapDeadline) { f.machine.Spec.Bootstrap.DataSecretName = nil }, ErrBootstrapUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, g := newBootstrapFixture(), NewWithT(t)
			f.source.Issuer = func(_ context.Context, v BootstrapVersion) (*BootstrapDeadline, error) {
				d := &BootstrapDeadline{Version: v, ExpiresAt: f.source.Now().Add(time.Hour)}
				tc.change(f, d)
				return d, nil
			}
			g.Expect(f.run(t)).To(MatchError(tc.want))
			g.Expect(f.deliveries).To(BeZero())
		})
	}
	f, g := newBootstrapFixture(), NewWithT(t)
	f.source.Issuer = func(context.Context, BootstrapVersion) (*BootstrapDeadline, error) { return nil, errors.New(sentinel) }
	g.Expect(f.run(t)).To(MatchError(ErrBootstrapUnavailable))
	g.Expect(f.deliveries).To(BeZero())
	f.source.Issuer = func(context.Context, BootstrapVersion) (*BootstrapDeadline, error) { return nil, nil }
	g.Expect(f.run(t)).To(Succeed())
	g.Expect(f.validity).To(Equal(ExpiryUnknown))
	g.Expect(f.deliveries).To(Equal(1))
}

func TestCheckReference(t *testing.T) {
	f, g := newBootstrapFixture(), NewWithT(t)
	foreign := f.key
	foreign.Namespace = "foreign"
	g.Expect(f.source.CheckReference(t.Context(), f.op, foreign)).To(MatchError(ErrBootstrapOwner))
	g.Expect(f.secretReads).To(BeZero())
	g.Expect(f.source.CheckReference(t.Context(), f.op, f.key)).To(Succeed())
	g.Expect(f.secretReads).To(Equal(1))
	g.Expect(f.deliveries).To(BeZero())
}
