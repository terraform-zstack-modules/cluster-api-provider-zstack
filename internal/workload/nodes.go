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

// Package workload observes workload identity without exposing a general
// purpose Kubernetes client or accepting a kubeconfig from a Machine.
package workload

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"reflect"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	configv1 "k8s.io/client-go/tools/clientcmd/api/v1"
	kcpv1 "sigs.k8s.io/cluster-api/api/controlplane/kubeadm/v1beta2"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
)

var ErrUnavailable = errors.New("WorkloadNodesUnavailable")

const kcpKind = "KubeadmControlPlane"

// +kubebuilder:rbac:groups=controlplane.cluster.x-k8s.io,resources=kubeadmcontrolplanes,verbs=get

type Reader struct {
	Management client.Reader
	Authorize  func(context.Context, *clusterv1.Cluster, *infrav1.ZStackCluster) error
}

// Nodes returns one complete snapshot or no results. All errors are fixed
// because even parser, TLS and API errors may contain confidential material.
func (r Reader) Nodes(ctx context.Context, owner *clusterv1.Cluster, infra *infrav1.ZStackCluster) ([]corev1.Node, error) {
	var nodes []corev1.Node
	err := r.observe(ctx, owner, infra, func(ctx context.Context, api *workloadAPI) error {
		var err error
		nodes, err = api.list(ctx)
		return err
	})
	if err != nil {
		return nil, ErrUnavailable
	}
	return nodes, nil
}

func (r Reader) observe(ctx context.Context, owner *clusterv1.Cluster, infra *infrav1.ZStackCluster, read func(context.Context, *workloadAPI) error) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if owner == nil || infra == nil || r.Management == nil || r.Authorize == nil || r.Authorize(ctx, owner, infra) != nil {
		return ErrUnavailable
	}
	var cluster clusterv1.Cluster
	var current infrav1.ZStackCluster
	if !r.live(ctx, owner, &cluster) || !r.live(ctx, infra, &current) || r.Authorize(ctx, &cluster, &current) != nil || !linked(&cluster, &current) {
		return ErrUnavailable
	}
	data, err := r.credentials(ctx, &cluster)
	if err != nil {
		return ErrUnavailable
	}
	defer clear(data)
	endpoint := cluster.Spec.ControlPlaneEndpoint
	cfg, err := clientTLS(data, cluster.Name, "https://"+endpoint.String())
	if err != nil || r.Authorize(ctx, &cluster, &current) != nil {
		return ErrUnavailable
	}

	api := newAPI(cfg, endpoint)
	defer api.client.CloseIdleConnections()
	if read(ctx, api) != nil || ctx.Err() != nil || r.Authorize(ctx, &cluster, &current) != nil {
		return ErrUnavailable
	}
	return nil
}

func (r Reader) live(ctx context.Context, original, current client.Object) bool {
	return r.sameObject(ctx, original, current, false)
}

func (r Reader) sameObject(ctx context.Context, original, current client.Object, retiring bool) bool {
	key := client.ObjectKeyFromObject(original)
	if original.GetUID() == "" || r.Management.Get(ctx, key, current) != nil {
		return false
	}
	return client.ObjectKeyFromObject(current) == key && original.GetUID() == current.GetUID() && readable(current, retiring)
}

func active(obj client.Object) bool {
	return readable(obj, false)
}

func readable(obj client.Object, retiring bool) bool {
	_, paused := obj.GetAnnotations()[clusterv1.PausedAnnotation]
	_, managed := obj.GetAnnotations()[clusterv1.ManagedByAnnotation]
	return obj.GetUID() != "" && (retiring || obj.GetDeletionTimestamp() == nil) && !paused && !managed
}

func linked(owner *clusterv1.Cluster, infra *infrav1.ZStackCluster) bool {
	ref := owner.Spec.InfrastructureRef
	endpoint := owner.Spec.ControlPlaneEndpoint
	matches := infra.Spec.ControlPlaneEndpoint != nil && endpoint == *infra.Spec.ControlPlaneEndpoint
	if infra.Spec.EndpointPolicy == infrav1.EndpointExternal {
		// The caller's mandatory Authorize verifies the protected binding
		// against the registered listener, owner UID and current address.
		matches = infra.Spec.ControlPlaneEndpoint == nil && infra.Annotations[infrav1.ClusterBindingAnnotation] != ""
	}
	addr, err := netip.ParseAddr(endpoint.Host)
	return err == nil && addr.Is4() && endpoint.IsValid() && (owner.Spec.Paused == nil || !*owner.Spec.Paused) &&
		ref.APIGroup == infrav1.GroupVersion.Group && ref.Kind == "ZStackCluster" && ref.Name == infra.Name &&
		owner.Namespace == infra.Namespace && matches && owned(infra, owner)
}

// CAPI may set a non-controller Cluster owner for standalone objects.
func owned(obj client.Object, owner *clusterv1.Cluster) bool {
	found := false
	for _, ref := range obj.GetOwnerReferences() {
		if ref.Kind != "Cluster" {
			continue
		}
		if found || ref.APIVersion != clusterv1.GroupVersion.String() || ref.UID != owner.UID || ref.Name != owner.Name {
			return false
		}
		found = true
	}
	return found
}

func (r Reader) credentials(ctx context.Context, owner *clusterv1.Cluster) ([]byte, error) {
	return r.pinnedCredentials(ctx, owner, nil)
}
func (r Reader) pinnedCredentials(ctx context.Context, owner *clusterv1.Cluster, pin *AccessPin) ([]byte, error) {
	return r.credentialsFor(ctx, owner, pin, false)
}

func (r Reader) credentialsFor(ctx context.Context, owner *clusterv1.Cluster, pin *AccessPin, retiring bool) ([]byte, error) {
	ref := owner.Spec.ControlPlaneRef
	if ref.APIGroup != kcpv1.GroupVersion.Group || ref.Kind != kcpKind || ref.Name == "" {
		return nil, ErrUnavailable
	}
	key := client.ObjectKey{Namespace: owner.Namespace, Name: ref.Name}
	var kcp kcpv1.KubeadmControlPlane
	if r.Management.Get(ctx, key, &kcp) != nil || key != client.ObjectKeyFromObject(&kcp) || !readable(&kcp, retiring) || !owned(&kcp, owner) ||
		kcp.Labels[clusterv1.ClusterNameLabel] != owner.Name || (pin != nil && pin.KCPUID != kcp.UID) {
		return nil, ErrUnavailable
	}
	key.Name = owner.Name + "-kubeconfig"
	var secret corev1.Secret
	if r.Management.Get(ctx, key, &secret) != nil || key != client.ObjectKeyFromObject(&secret) || !active(&secret) ||
		(pin != nil && secret.UID != pin.SecretUID) || secret.Type != clusterv1.ClusterSecretType || secret.Labels[clusterv1.ClusterNameLabel] != owner.Name || len(secret.OwnerReferences) != 1 {
		return nil, ErrUnavailable
	}
	controller := metav1.GetControllerOf(&secret)
	if controller == nil || controller.UID != kcp.UID || controller.Name != kcp.Name || controller.Kind != kcpKind || controller.APIVersion != kcpv1.GroupVersion.String() {
		return nil, ErrUnavailable
	}
	return secret.Data["value"], nil
}

// Accept only the exact single-context shape emitted by CAPI kubeconfig.New.
// Never let clientcmd apply local defaults, load files or execute plugins.
func clientTLS(data []byte, name, endpoint string) (*tls.Config, error) {
	var raw configv1.Config
	defer wipe(&raw)
	return parseTLS(data, name, endpoint, &raw)
}

func wipe(raw *configv1.Config) {
	for i := range raw.AuthInfos {
		clear(raw.AuthInfos[i].AuthInfo.ClientKeyData)
	}
}

func parseTLS(data []byte, name, endpoint string, raw *configv1.Config) (*tls.Config, error) {
	if len(data) == 0 || yaml.UnmarshalStrict(data, raw) != nil || len(raw.Clusters) != 1 || len(raw.AuthInfos) != 1 {
		return nil, ErrUnavailable
	}
	ca := raw.Clusters[0].Cluster.CertificateAuthorityData
	auth := raw.AuthInfos[0].AuthInfo

	user := name + "-admin"
	selected := user + "@" + name
	expected := configv1.Config{
		APIVersion: "v1", Kind: "Config", CurrentContext: selected,
		Clusters:  []configv1.NamedCluster{{Name: name, Cluster: configv1.Cluster{Server: endpoint, CertificateAuthorityData: ca}}},
		Contexts:  []configv1.NamedContext{{Name: selected, Context: configv1.Context{Cluster: name, AuthInfo: user}}},
		AuthInfos: []configv1.NamedAuthInfo{{Name: user, AuthInfo: configv1.AuthInfo{ClientCertificateData: auth.ClientCertificateData, ClientKeyData: auth.ClientKeyData}}},
	}
	if !reflect.DeepEqual(*raw, expected) {
		return nil, ErrUnavailable
	}
	roots := x509.NewCertPool()
	pair, err := tls.X509KeyPair(auth.ClientCertificateData, auth.ClientKeyData)
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		return nil, ErrUnavailable
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, ErrUnavailable
	}
	if _, err = leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return nil, ErrUnavailable
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: []tls.Certificate{pair}}, nil
}

type workloadAPI struct {
	origin string
	client *http.Client
}

func newAPI(cfg *tls.Config, endpoint clusterv1.APIEndpoint) *workloadAPI {
	// An explicit transport with nil Proxy ignores all proxy environment variables.
	tr := &http.Transport{TLSClientConfig: cfg, DisableCompression: true, MaxResponseHeaderBytes: 1 << 16}
	return &workloadAPI{origin: "https://" + endpoint.String(), client: &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

var errNotFound = errors.New("WorkloadObjectNotFound")

func (api *workloadAPI) get(ctx context.Context, path string, out any) error {
	return api.request(ctx, http.MethodGet, path, nil, http.StatusOK, out)
}
func (api *workloadAPI) request(ctx context.Context, method, path string, body io.Reader, status int, out any) error {
	const limit = 8 << 20
	req, err := http.NewRequestWithContext(ctx, method, api.origin+path, body)
	if err != nil {
		return ErrUnavailable
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := api.client.Do(req)
	if err != nil {
		return ErrUnavailable
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return errNotFound
	}
	if resp.StatusCode != status {
		return ErrUnavailable
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(data) > limit || json.Unmarshal(data, out) != nil {
		return ErrUnavailable
	}
	return nil
}

func (api *workloadAPI) list(ctx context.Context) ([]corev1.Node, error) {
	var nodes corev1.NodeList
	if api.get(ctx, "/api/v1/nodes", &nodes) != nil || nodes.APIVersion != "v1" || nodes.Kind != "NodeList" ||
		nodes.ResourceVersion == "" || nodes.Continue != "" || nodes.Items == nil || (nodes.RemainingItemCount != nil && *nodes.RemainingItemCount != 0) {
		return nil, ErrUnavailable
	}
	return nodes.Items, nil
}
