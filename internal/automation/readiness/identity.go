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

package readiness

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"time"

	auth "k8s.io/api/authentication/v1"
	core "k8s.io/api/core/v1"
	rbac "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/cni"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/readiness/probe"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
)

const (
	readVerb    = "get"
	runner      = "runner"
	viewer      = "reader"
	ownerKey    = "infrastructure.cluster.x-k8s.io/probe-cluster"
	securityKey = "pod-security.kubernetes.io/enforce"
	lifetime    = 600 * time.Second
)

func connect(ctx context.Context, mgmt delivery.ManagementTarget, t probe.Target, a cni.Authority) (client.Client, func(), error) {
	ep, err := netip.ParseAddrPort(strings.TrimPrefix(t.Server, "https://"))
	if err != nil || ep.Port() != 6443 || !ep.Addr().Is4() || !ep.Addr().IsGlobalUnicast() || t.Server != "https://"+ep.String() ||
		mgmt.Server == "" || mgmt.Server == t.Server || mgmt.SystemUID == "" || t.SystemUID == "" || mgmt.SystemUID == t.SystemUID ||
		mgmt.CASHA256 == "" || strings.TrimPrefix(mgmt.CASHA256, "sha256:") == t.CASHA256 || t.CASHA256 != fmt.Sprintf("%x", sha256.Sum256(a.CA)) || t.ClusterUID == "" {
		return nil, nil, ErrUnavailable
	}
	pair, err := tls.X509KeyPair(a.Certificate, a.Key)
	pool := x509.NewCertPool()
	if err != nil || !pool.AppendCertsFromPEM(a.CA) {
		return nil, nil, ErrUnavailable
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}}
	hc := &http.Client{Transport: tr, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	cfg := &rest.Config{Host: t.Server, WarningHandler: rest.NoWarnings{}}
	api, err := client.New(cfg, client.Options{HTTPClient: hc})
	var ns core.Namespace
	if err != nil || api.Get(ctx, client.ObjectKey{Name: metav1.NamespaceSystem}, &ns) != nil || ns.UID != t.SystemUID || ns.DeletionTimestamp != nil {
		tr.CloseIdleConnections()
		return nil, nil, ErrUnavailable
	}
	return api, tr.CloseIdleConnections, nil
}

func objects(uid types.UID, who string) []client.Object {
	ns := probe.Namespace
	if who == viewer {
		ns = "capz-access"
	}
	meta := func(namespace, name string) metav1.ObjectMeta {
		return metav1.ObjectMeta{Namespace: namespace, Name: name, Annotations: map[string]string{ownerKey: string(uid)}}
	}
	space := &core.Namespace{ObjectMeta: meta("", ns)}
	space.Labels = map[string]string{securityKey: "restricted"}
	sa := &core.ServiceAccount{ObjectMeta: meta(ns, who), AutomountServiceAccountToken: new(false)}
	subjects := []rbac.Subject{{Kind: "ServiceAccount", Namespace: ns, Name: who}}
	role := &rbac.ClusterRole{ObjectMeta: meta("", ns), Rules: []rbac.PolicyRule{
		{Verbs: []string{"list"}, APIGroups: []string{""}, Resources: []string{"nodes"}},
		{Verbs: []string{readVerb}, APIGroups: []string{""}, Resources: []string{"namespaces"}, ResourceNames: []string{metav1.NamespaceSystem}},
	}}
	binding := &rbac.ClusterRoleBinding{ObjectMeta: meta("", ns), Subjects: subjects, RoleRef: rbac.RoleRef{APIGroup: rbac.GroupName, Kind: "ClusterRole", Name: ns}}
	out := []client.Object{space, role, sa, binding}
	if who == runner {
		local := &rbac.Role{ObjectMeta: meta(ns, who), Rules: []rbac.PolicyRule{{Verbs: []string{readVerb, "create", "delete"}, APIGroups: []string{""}, Resources: []string{"pods", "services"}}}}
		link := &rbac.RoleBinding{ObjectMeta: meta(ns, who), Subjects: subjects, RoleRef: rbac.RoleRef{APIGroup: rbac.GroupName, Kind: "Role", Name: who}}
		out = append(out, local, link)
	}
	return out
}

func exact(want, got client.Object) bool {
	if got.GetDeletionTimestamp() != nil || got.GetUID() == "" || got.GetAnnotations()[ownerKey] != want.GetAnnotations()[ownerKey] {
		return false
	}
	switch x := got.(type) {
	case *core.Namespace:
		return x.Labels[securityKey] == "restricted" && x.Status.Phase == core.NamespaceActive
	case *core.ServiceAccount:
		return x.AutomountServiceAccountToken != nil && !*x.AutomountServiceAccountToken && len(x.Secrets) == 0
	case *rbac.ClusterRole:
		return x.AggregationRule == nil && reflect.DeepEqual(x.Rules, want.(*rbac.ClusterRole).Rules)
	case *rbac.Role:
		return reflect.DeepEqual(x.Rules, want.(*rbac.Role).Rules)
	case *rbac.ClusterRoleBinding:
		w := want.(*rbac.ClusterRoleBinding)
		return x.RoleRef == w.RoleRef && slices.Equal(x.Subjects, w.Subjects)
	case *rbac.RoleBinding:
		w := want.(*rbac.RoleBinding)
		return x.RoleRef == w.RoleRef && slices.Equal(x.Subjects, w.Subjects)
	}
	return false
}

// Only the standard discovery and self-review grants may supplement the
// dedicated role. Never export a bearer with unrelated inherited bindings.
func isolated(ctx context.Context, api client.Client, sa *core.ServiceAccount) bool {
	var local rbac.RoleBindingList
	var global rbac.ClusterRoleBindingList
	if api.List(ctx, &local) != nil || local.Continue != "" || api.List(ctx, &global) != nil || global.Continue != "" {
		return false
	}
	match := func(s rbac.Subject) bool {
		switch s.Kind {
		case "ServiceAccount":
			return (s.Namespace == "" || s.Namespace == sa.Namespace) && s.Name == sa.Name
		case "User":
			return s.Name == "system:serviceaccount:"+sa.Namespace+":"+sa.Name
		case "Group":
			return s.Name == "system:serviceaccounts" || s.Name == "system:serviceaccounts:"+sa.Namespace || s.Name == "system:authenticated"
		}
		return false
	}
	for _, b := range local.Items {
		if b.Namespace == sa.Namespace && b.Name == runner && sa.Name == runner {
			continue
		}
		if slices.ContainsFunc(b.Subjects, match) {
			return false
		}
	}
	for _, b := range global.Items {
		if b.Name == sa.Namespace {
			continue
		}
		if slices.ContainsFunc(b.Subjects, match) && !standard(ctx, api, b.RoleRef) {
			return false
		}
	}
	return true
}

// Preflight all reserved objects before creating any. The namespace and RBAC
// persist across token rotations and are never adopted from another owner.
func prepare(ctx context.Context, api client.Client, want []client.Object, create bool) (*core.ServiceAccount, error) {
	var missing []client.Object
	var sa *core.ServiceAccount
	for _, obj := range want {
		got := obj.DeepCopyObject().(client.Object)
		err := api.Get(ctx, client.ObjectKeyFromObject(obj), got)
		if create && apierrors.IsNotFound(err) {
			missing = append(missing, obj)
			continue
		}
		if err != nil || !exact(obj, got) {
			return nil, ErrUnavailable
		}
		if acct, ok := got.(*core.ServiceAccount); ok {
			sa = acct
		}
	}
	if len(missing) > 0 {
		for _, obj := range missing {
			got := obj.DeepCopyObject().(client.Object)
			if api.Create(ctx, got) != nil || !exact(obj, got) {
				return nil, ErrUnavailable
			}
		}
		return prepare(ctx, api, want, false)
	}
	if sa == nil || !isolated(ctx, api, sa) {
		return nil, ErrUnavailable
	}
	return sa, nil
}

func issue(ctx context.Context, mgmt delivery.ManagementTarget, t probe.Target, a cni.Authority, who string) (string, error) {
	api, closeClient, err := connect(ctx, mgmt, t, a)
	if err != nil {
		return "", err
	}
	defer closeClient()
	return mint(ctx, api, t, a.CA, who)
}

func mint(ctx context.Context, api client.Client, t probe.Target, ca []byte, who string) (string, error) {
	want := objects(t.ClusterUID, who)
	sa, err := prepare(ctx, api, want, true)
	if err != nil {
		return "", err
	}
	req := &auth.TokenRequest{Spec: auth.TokenRequestSpec{ExpirationSeconds: new(int64(lifetime / time.Second))}}
	if api.SubResource("token").Create(ctx, sa, req) != nil || req.Status.Token == "" ||
		!req.Status.ExpirationTimestamp.After(time.Now().Add(4*time.Minute)) || req.Status.ExpirationTimestamp.After(time.Now().Add(lifetime+5*time.Second)) {
		return "", ErrUnavailable
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: x509.NewCertPool()}}
	defer tr.CloseIdleConnections()
	if !tr.TLSClientConfig.RootCAs.AppendCertsFromPEM(ca) {
		return "", ErrUnavailable
	}
	cfg := &rest.Config{Host: t.Server, BearerToken: req.Status.Token, Transport: tr, Timeout: 10 * time.Second, WarningHandler: rest.NoWarnings{}}
	hc, err := rest.HTTPClientFor(cfg)
	if err != nil {
		return "", ErrUnavailable
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	k, err := kubernetes.NewForConfigAndClient(cfg, hc)
	if err != nil {
		return "", ErrUnavailable
	}
	review, err := k.AuthenticationV1().SelfSubjectReviews().Create(ctx, &auth.SelfSubjectReview{}, metav1.CreateOptions{})
	if err != nil || review.Status.UserInfo.Username != "system:serviceaccount:"+sa.Namespace+":"+sa.Name || review.Status.UserInfo.UID != string(sa.UID) {
		return "", ErrUnavailable
	}
	current, err := prepare(ctx, api, want, false)
	if err != nil || current.UID != sa.UID {
		return "", ErrUnavailable
	}
	return req.Status.Token, nil
}

func standard(ctx context.Context, api client.Reader, ref rbac.RoleRef) bool {
	if ref.Kind != "ClusterRole" || !slices.Contains([]string{"system:basic-user", "system:discovery", "system:public-info-viewer", "system:service-account-issuer-discovery", "system:cluster-trust-bundle-discovery"}, ref.Name) {
		return false
	}
	var role rbac.ClusterRole
	if api.Get(ctx, client.ObjectKey{Name: ref.Name}, &role) != nil || role.DeletionTimestamp != nil || role.AggregationRule != nil {
		return false
	}
	for _, rule := range role.Rules {
		if ref.Name == "system:cluster-trust-bundle-discovery" && slices.Equal(rule.APIGroups, []string{"certificates.k8s.io"}) && slices.Equal(rule.Resources, []string{"clustertrustbundles"}) && slices.Equal(rule.Verbs, []string{readVerb, "list", "watch"}) && len(rule.NonResourceURLs) == 0 {
			continue
		}
		if !safeRule(rule) {
			return false
		}
	}
	return true
}

func safeRule(rule rbac.PolicyRule) bool {
	if len(rule.Verbs) != 1 {
		return false
	}
	if rule.Verbs[0] == "create" && len(rule.APIGroups) == 1 && len(rule.NonResourceURLs) == 0 {
		for _, r := range rule.Resources {
			if rule.APIGroups[0] == "authentication.k8s.io" && r == "selfsubjectreviews" {
				continue
			}
			if rule.APIGroups[0] != "authorization.k8s.io" || (r != "selfsubjectaccessreviews" && r != "selfsubjectrulesreviews") {
				return false
			}
		}
		return true
	}
	if rule.Verbs[0] != readVerb || len(rule.Resources) != 0 || len(rule.APIGroups) != 0 {
		return false
	}
	for _, path := range rule.NonResourceURLs {
		switch path {
		case "/api", "/api/*", "/apis", "/apis/*", "/healthz", "/livez", "/openapi", "/openapi/*", "/readyz", "/version", "/version/", "/.well-known/openid-configuration", "/openid/v1/jwks", "/openid/v1/jwks/", "/.well-known/openid-configuration/":
		default:
			return false
		}
	}
	return true
}
