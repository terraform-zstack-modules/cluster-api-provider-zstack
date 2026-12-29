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

package main

import (
	"context"
	"crypto/rand"
	"net/http"
	"strings"
	"time"

	auth "k8s.io/api/authentication/v1"
	core "k8s.io/api/core/v1"
	rbac "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// Each loan owns fresh, unmounted, randomly named objects. Permission to
// delete one exact Secret is issued only after the original was pinned.
func loan(ctx context.Context, cfg *rest.Config, name string, use func(client.Client, *http.Client) error) (err error) {
	hc, e := rest.HTTPClientFor(cfg)
	if e != nil {
		return errDenied
	}
	defer hc.CloseIdleConnections()
	hc.CheckRedirect = noRedirect
	admin, e := client.New(cfg, client.Options{HTTPClient: hc})
	if e != nil {
		return errDenied
	}
	id := "capz-init-" + strings.ToLower(rand.Text())
	obj := func(ns string) meta.ObjectMeta { return meta.ObjectMeta{Namespace: ns, Name: id} }
	sa := &core.ServiceAccount{ObjectMeta: obj(system), AutomountServiceAccountToken: new(false)}
	reader := &rbac.ClusterRole{ObjectMeta: obj(""), Rules: []rbac.PolicyRule{
		{APIGroups: []string{""}, Resources: []string{"nodes"}, Verbs: []string{"list"}},
		{APIGroups: []string{""}, Resources: []string{"namespaces"}, ResourceNames: []string{system}, Verbs: []string{"get"}},
	}}
	const leaseNS = "kube-node-lease"
	leases := &rbac.Role{ObjectMeta: obj(leaseNS), Rules: []rbac.PolicyRule{
		{APIGroups: []string{"coordination.k8s.io"}, Resources: []string{"leases"}, Verbs: []string{"get"}},
	}}
	subjects := []rbac.Subject{{Kind: "ServiceAccount", Namespace: system, Name: id}}
	read := &rbac.ClusterRoleBinding{ObjectMeta: obj(""), Subjects: subjects,
		RoleRef: rbac.RoleRef{APIGroup: rbac.GroupName, Kind: "ClusterRole", Name: id}}
	rule := &rbac.Role{ObjectMeta: obj(system), Rules: []rbac.PolicyRule{
		{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"list"}},
	}}
	if name != "" {
		if !pattern.MatchString(name) {
			return errDenied
		}
		rule.Rules = append(rule.Rules, rbac.PolicyRule{APIGroups: []string{""}, Resources: []string{"secrets"},
			ResourceNames: []string{name}, Verbs: []string{"delete"}})
	}
	binding := &rbac.RoleBinding{ObjectMeta: obj(system), Subjects: subjects,
		RoleRef: rbac.RoleRef{APIGroup: rbac.GroupName, Kind: "Role", Name: id}}
	allowLeases := binding.DeepCopy()
	allowLeases.Namespace = leaseNS
	for _, item := range []client.Object{sa, reader, read, leases, allowLeases, rule, binding} {
		if admin.Create(ctx, item) != nil || item.GetUID() == "" {
			return errDenied
		}
		defer func() {
			stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), 4*time.Second)
			defer cancel()
			uid := item.GetUID()
			if admin.Delete(stop, item, client.Preconditions{UID: &uid}) != nil ||
				!apierrors.IsNotFound(admin.Get(stop, client.ObjectKeyFromObject(item), item)) {
				err = errDenied
			}
		}()
	}
	var request auth.TokenRequest
	request.Spec.ExpirationSeconds = new(int64(600))
	if admin.SubResource("token").Create(ctx, sa, &request) != nil || request.Status.Token == "" ||
		request.Status.ExpirationTimestamp.After(time.Now().Add(11*time.Minute)) {
		return errDenied
	}
	limited := &rest.Config{Host: cfg.Host, Timeout: cfg.Timeout,
		TLSClientConfig: rest.TLSClientConfig{CAData: cfg.CAData},
		Proxy:           cfg.Proxy, WarningHandler: rest.NoWarnings{}, BearerToken: request.Status.Token}
	h, e := rest.HTTPClientFor(limited)
	if e != nil {
		return errDenied
	}
	defer h.CloseIdleConnections()
	h.CheckRedirect = noRedirect
	api, e := client.New(limited, client.Options{HTTPClient: h})
	if e != nil {
		return errDenied
	}
	return use(api, h)
}
