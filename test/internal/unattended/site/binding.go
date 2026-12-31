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
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	auth "k8s.io/api/authentication/v1"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	u "github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/unattended"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/release/v03/seal"
)

// Binding records an authenticated station readback or an independently
// closed reservation which failed before the station was enrolled.
// The stable site ID never substitutes for either live Kubernetes UID.
type Binding struct {
	AttemptUID, IdentityUID, PolicyUID, Origin string
	Connection                                 seal.Connection
	BeforeEnrollment                           *BootClosure `json:",omitempty"`
}

func (b Binding) raw() []byte {
	b.Origin = ""
	raw, _ := json.Marshal(b)
	return raw
}
func (b Binding) valid(p u.Plan, id string, seen map[string]bool) bool {
	if b.BeforeEnrollment != nil || b.AttemptUID != id || b.Connection.Platform != p.Platform || b.Connection.Project != p.Project ||
		b.Connection.ID() != p.ConnectionID || b.Origin != u.Digest(b.raw()) || !unique(seen, b.Origin) {
		return false
	}
	for _, v := range []string{b.IdentityUID, b.PolicyUID} {
		if !attemptID.MatchString(v) || v == "00000000-0000-0000-0000-000000000000" || seen[v] || v == id {
			return false
		}
		seen[v] = true
	}
	return true
}

func observerClient(ctx context.Context, source *os.Root, b Boot) (client.WithWatch, error) {
	ip, err := netip.ParseAddrPort(strings.TrimPrefix(b.Server, "https://"))
	if err != nil || !ip.Addr().IsPrivate() || !ip.Addr().Is4() || ip.Port() != 6443 || b.Server != "https://"+ip.String() {
		return nil, ErrObservation
	}
	root, err := openPrivate(filepath.Join(source.Name(), b.Attempt+".observer"))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	ca, err := read(root, "management.ca")
	if err != nil || u.Digest(ca) != b.CASHA256 {
		return nil, ErrObservation
	}
	cfg := &rest.Config{Host: b.Server, Proxy: http.ProxyURL(nil),
		TLSClientConfig: rest.TLSClientConfig{CAData: ca}, WarningHandler: rest.NoWarnings{}}
	// The watch completion proof counts JSON frames, including for core ConfigMaps.
	cfg.ContentType = runtime.ContentTypeJSON
	cfg.AcceptContentTypes = runtime.ContentTypeJSON
	hc, err := rest.HTTPClientFor(cfg)
	if err != nil {
		return nil, ErrObservation
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	var who observerPins
	if receive(ctx, root, "observer.json", &who) != nil || who.Namespace == "" || who.Name != "capz-site-observer" ||
		!attemptID.MatchString(who.UID) || !attemptID.MatchString(who.SystemUID) {
		return nil, ErrObservation
	}
	original := *hc
	rotator, err := newObserverTransport(root, hc.Transport, func(ctx context.Context, rt http.RoundTripper) bool {
		candidate := original
		candidate.Transport = rt
		return authenticatedObserver(ctx, who, cfg, &candidate)
	})
	if err != nil {
		return nil, ErrObservation
	}
	hc.Transport = rotator
	if _, err = rotator.current(ctx); err != nil {
		return nil, ErrObservation
	}
	scheme := runtime.NewScheme()
	if core.AddToScheme(scheme) != nil || infra.AddToScheme(scheme) != nil {
		return nil, ErrObservation
	}
	return client.NewWithWatch(cfg, client.Options{Scheme: scheme, HTTPClient: hc})
}

func bytesInvalid(b []byte) bool {
	return len(b) == 0 || len(b) > 65536 || strings.ContainsAny(string(b), " \r\n\t")
}

func readBinding(ctx context.Context, api client.Reader, b Boot) (Binding, error) {
	var identity infra.ZStackClusterIdentity
	var policy infra.ZStackResourcePolicy
	if api.Get(ctx, client.ObjectKey{Name: b.Spec.IdentityRef}, &identity) != nil ||
		api.Get(ctx, client.ObjectKey{Name: b.Spec.PolicyRef}, &policy) != nil || identity.DeletionTimestamp != nil || policy.DeletionTimestamp != nil ||
		identity.Name != b.Spec.IdentityRef || policy.Name != b.Spec.PolicyRef || policy.Spec.IdentityRef.Name != identity.Name ||
		policy.Spec.IdentityRef.UID != string(identity.UID) || !policy.Spec.Enabled || !policy.Spec.AllowStopStart ||
		policy.Spec.KubernetesVersion != b.Spec.KubernetesVersion || !time.Now().Before(policy.Spec.ValidUntil.Time) {
		return Binding{}, ErrObservation
	}
	binding := Binding{AttemptUID: b.Attempt, IdentityUID: string(identity.UID), PolicyUID: string(policy.UID),
		Connection: seal.Connection{Platform: string(identity.Spec.Platform), Endpoint: identity.Spec.Endpoint, Project: policy.Spec.Project, AccountUUID: policy.Spec.AccountUUID}}
	binding.Origin = u.Digest(binding.raw())
	return binding, nil
}

func authenticatedObserver(ctx context.Context, who observerPins, cfg *rest.Config, hc *http.Client) bool {
	k, err := kubernetes.NewForConfigAndClient(cfg, hc)
	if err != nil {
		return false
	}
	self, err := k.AuthenticationV1().SelfSubjectReviews().Create(ctx, &auth.SelfSubjectReview{}, meta.CreateOptions{})
	if err != nil || self.Status.UserInfo.Username != "system:serviceaccount:"+who.Namespace+":"+who.Name || self.Status.UserInfo.UID != who.UID {
		return false
	}
	ns, err := k.CoreV1().Namespaces().Get(ctx, meta.NamespaceSystem, meta.GetOptions{})
	return err == nil && string(ns.UID) == who.SystemUID && ns.DeletionTimestamp == nil
}
