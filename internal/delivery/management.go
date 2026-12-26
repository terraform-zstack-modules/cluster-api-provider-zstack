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

package delivery

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	kcpv1 "sigs.k8s.io/cluster-api/api/controlplane/kubeadm/v1beta2"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
)

// ManagementTarget pins the protected management API and its kube-system identity.
type ManagementTarget struct {
	Server    string    `json:"server"`
	CASHA256  string    `json:"caSHA256"`
	SystemUID types.UID `json:"systemUID"`
}

var errRejected = errors.New("ManagementIdentityRejected")

// Connect reads the CA and short-lived token from separate files. No proxies, redirects or exec plugins.
func (t ManagementTarget) Connect(ctx context.Context, ca, token string) (client.Client, error) {
	address, err := netip.ParseAddrPort(strings.TrimPrefix(t.Server, "https://"))
	if err != nil || t.Server != "https://"+address.String() || address.Port() != 6443 || !address.Addr().Is4() ||
		!address.Addr().IsGlobalUnicast() && !address.Addr().IsLoopback() || t.SystemUID == "" {
		return nil, errRejected
	}
	bundle, err := os.ReadFile(ca)
	roots := x509.NewCertPool()
	if err != nil || fmt.Sprintf("sha256:%x", sha256.Sum256(bundle)) != t.CASHA256 || !roots.AppendCertsFromPEM(bundle) {
		return nil, errRejected
	}
	raw, err := os.ReadFile(token)
	if err != nil {
		return nil, errRejected
	}
	defer clear(raw)
	bearer := strings.TrimSpace(string(raw))
	if bearer == "" || strings.ContainsAny(bearer, " \t\r\n") {
		return nil, errRejected
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	cfg := &rest.Config{Host: t.Server, BearerToken: bearer, Transport: transport, Timeout: 12 * time.Second,
		WarningHandler: rest.NoWarnings{}}
	hc, err := rest.HTTPClientFor(cfg)
	if err != nil {
		return nil, errRejected
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, clusterv1.AddToScheme, kcpv1.AddToScheme, infrav1.AddToScheme} {
		if add(scheme) != nil {
			return nil, errRejected
		}
	}
	api, err := client.New(cfg, client.Options{HTTPClient: hc, Scheme: scheme})
	if err != nil {
		return nil, errRejected
	}
	var ns core.Namespace
	if api.Get(ctx, client.ObjectKey{Name: metav1.NamespaceSystem}, &ns) != nil ||
		ns.UID != t.SystemUID || ns.DeletionTimestamp != nil {
		return nil, errRejected
	}
	return api, nil
}
