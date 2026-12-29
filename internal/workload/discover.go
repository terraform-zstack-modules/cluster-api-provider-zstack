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
	"crypto/tls"

	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	configv1 "k8s.io/client-go/tools/clientcmd/api/v1"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
)

// Discover authenticates an original KCP-owned kubeconfig and reports the
// public identity only. Callers must persist and compare it before use.
func (r Reader) Discover(ctx context.Context, owner *capi.Cluster, target *infra.ZStackCluster, pin AccessPin) (AccessPin, error) {
	var c capi.Cluster
	var z infra.ZStackCluster
	var secret core.Secret
	if owner == nil || target == nil || pin.ManagementUID == "" || pin.KCPUID == "" || r.Management == nil || r.Authorize == nil ||
		!r.live(ctx, owner, &c) || !r.live(ctx, target, &z) || !linked(&c, &z) || r.Authorize(ctx, &c, &z) != nil ||
		r.Management.Get(ctx, client.ObjectKey{Namespace: c.Namespace, Name: c.Name + "-kubeconfig"}, &secret) != nil || secret.UID == "" {
		return AccessPin{}, ErrUnavailable
	}
	defer clear(secret.Data["value"])
	pin.SecretUID = secret.UID
	data, err := r.pinnedCredentials(ctx, &c, &pin)
	if err != nil {
		return AccessPin{}, ErrUnavailable
	}
	defer clear(data)
	var raw configv1.Config
	defer wipe(&raw)
	ep := c.Spec.ControlPlaneEndpoint
	cfg, err := parseTLS(data, c.Name, "https://"+ep.String(), &raw)
	if err != nil {
		return AccessPin{}, ErrUnavailable
	}
	pin.CA = append([]byte(nil), raw.Clusters[0].Cluster.CertificateAuthorityData...)
	if !exactPEM(&raw, pin.CA) {
		return AccessPin{}, ErrUnavailable
	}
	api := newAPI(cfg, ep)
	defer api.client.CloseIdleConnections()
	var ns core.Namespace
	if api.get(ctx, "/api/v1/namespaces/kube-system", &ns) != nil || ns.UID == "" || ns.Name != metav1.NamespaceSystem || ns.DeletionTimestamp != nil ||
		ns.UID == pin.ManagementUID || pin.SystemUID != "" && pin.SystemUID != ns.UID {
		return AccessPin{}, ErrUnavailable
	}
	pin.SystemUID = ns.UID
	if r.Deliver(ctx, &c, &z, pin, func([]byte) error { return nil }) != nil {
		return AccessPin{}, ErrUnavailable
	}
	return pin, nil
}

// ControlTLS verifies the original KCP chain before the frontend can route
// any traffic. A health check must still verify the backend using this CA.
func (r Reader) ControlTLS(ctx context.Context, owner *capi.Cluster, target *infra.ZStackCluster, kcp types.UID) (*tls.Config, error) {
	var c capi.Cluster
	var z infra.ZStackCluster
	var secret core.Secret
	if owner == nil || target == nil || kcp == "" || r.Management == nil || r.Authorize == nil ||
		!r.live(ctx, owner, &c) || !r.live(ctx, target, &z) || !linked(&c, &z) || r.Authorize(ctx, &c, &z) != nil ||
		r.Management.Get(ctx, client.ObjectKey{Namespace: c.Namespace, Name: c.Name + "-kubeconfig"}, &secret) != nil || secret.UID == "" {
		return nil, ErrUnavailable
	}
	defer clear(secret.Data["value"])
	pin := AccessPin{KCPUID: kcp, SecretUID: secret.UID}
	data, err := r.pinnedCredentials(ctx, &c, &pin)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer clear(data)
	var raw configv1.Config
	defer wipe(&raw)
	cfg, err := parseTLS(data, c.Name, "https://"+c.Spec.ControlPlaneEndpoint.String(), &raw)
	if err != nil || !exactPEM(&raw, raw.Clusters[0].Cluster.CertificateAuthorityData) {
		return nil, ErrUnavailable
	}
	return cfg, nil
}
