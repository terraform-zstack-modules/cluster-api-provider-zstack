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

package cni

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	authentication "k8s.io/api/authentication/v1"
	authorization "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"
)

var (
	ErrAPI        = errors.New("WorkloadAPIUnavailable")
	ErrIdentity   = errors.New("WrongWorkloadTargetOrIdentity")
	ErrPermission = errors.New("CNIInstallerPermissionDenied")
)

type workload struct {
	server, token string
	client        *http.Client
}

func connect(t Target, ca []byte, token string) (*workload, error) {
	u, err := url.Parse(t.Server)
	roots := x509.NewCertPool()
	token = strings.TrimSpace(token)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || t.Server != "https://"+u.Host ||
		token == "" || strings.ContainsAny(token, " \n\r\t") || !roots.AppendCertsFromPEM(ca) {
		return nil, ErrIdentity
	}
	return &workload{server: t.Server, token: token, client: &http.Client{
		Timeout:       20 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// Do not echo server errors, admission responses or authentication material.
func (w *workload) call(ctx context.Context, path string, body, out any) error {
	method := http.MethodGet
	var payload []byte
	if body != nil {
		method = http.MethodPost
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			return ErrMaterials
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, w.server+path, bytes.NewReader(payload))
	if err != nil {
		return ErrAPI
	}
	req.Header.Set("Authorization", "Bearer "+w.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := w.client.Do(req)
	if err != nil {
		return ErrAPI
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		return ErrPermission
	case http.StatusNotFound:
		return errAbsent
	case http.StatusConflict:
		return ErrConflict
	case http.StatusOK, http.StatusCreated:
		if json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(out) != nil {
			return ErrAPI
		}
		return nil
	default:
		return ErrAPI
	}
}

func (w *workload) allowed(ctx context.Context, a authorization.ResourceAttributes) (bool, error) {
	const version = "authorization.k8s.io/v1"
	review := authorization.SelfSubjectAccessReview{
		TypeMeta: metav1.TypeMeta{APIVersion: version, Kind: "SelfSubjectAccessReview"},
		Spec:     authorization.SelfSubjectAccessReviewSpec{ResourceAttributes: &a},
	}
	var response authorization.SelfSubjectAccessReview
	if err := w.call(ctx, "/apis/"+version+"/selfsubjectaccessreviews", review, &response); err != nil {
		return false, err
	}
	if response.Status.EvaluationError != "" {
		return false, ErrPermission
	}
	return response.Status.Allowed && !response.Status.Denied, nil
}

func (w *workload) checkTarget(ctx context.Context, t Target) error {
	const version = "authentication.k8s.io/v1"
	input := metav1.TypeMeta{APIVersion: version, Kind: "SelfSubjectReview"}
	var auth authentication.SelfSubjectReview
	if err := w.call(ctx, "/apis/"+version+"/selfsubjectreviews", input, &auth); err != nil {
		return err
	}
	if auth.Status.UserInfo.Username != "system:serviceaccount:"+Namespace+":"+Account {
		return ErrIdentity
	}
	admin, err := w.allowed(ctx, authorization.ResourceAttributes{Verb: "*", Group: "*", Resource: "*"})
	if err != nil {
		return err
	}
	if admin {
		return ErrIdentity
	}
	var ns corev1.Namespace
	if err = w.call(ctx, "/api/v1/namespaces/"+Namespace, nil, &ns); err != nil {
		return err
	}
	if string(ns.UID) != t.SystemUID || ns.Name != Namespace || ns.DeletionTimestamp != nil {
		return ErrIdentity
	}
	var v struct{ GitVersion string }
	if err = w.call(ctx, "/version", nil, &v); err != nil {
		return err
	}
	if v.GitVersion != Version {
		return ErrIdentity
	}
	var cm corev1.ConfigMap
	if err = w.call(ctx, "/api/v1/namespaces/"+Namespace+"/configmaps/kubeadm-config", nil, &cm); err != nil {
		return err
	}
	var cfg struct {
		KubernetesVersion string
		Networking        struct{ PodSubnet, ServiceSubnet string }
	}
	if yaml.Unmarshal([]byte(cm.Data["ClusterConfiguration"]), &cfg) != nil || cfg.KubernetesVersion != Version ||
		cfg.Networking.PodSubnet != t.PodCIDR || cfg.Networking.ServiceSubnet != t.ServiceCIDR {
		return ErrNetwork
	}
	return nil
}
