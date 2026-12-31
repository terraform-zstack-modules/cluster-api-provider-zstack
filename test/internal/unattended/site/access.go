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
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"reflect"
	"strings"
	"time"

	auth "k8s.io/api/authentication/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	cfg "k8s.io/client-go/tools/clientcmd/api/v1"
	strict "sigs.k8s.io/json"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	u "github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/unattended"
)

const workloadKind = "workload"

// Download is the management service's authenticated operation. The site
// supplies two independent, already authenticated caller sessions.
type Download func(context.Context, delivery.AccessRequest, io.Writer) error

type Access struct {
	Owner, Foreign            Download
	Project, Server, CASHA256 string
	SystemUID                 types.UID
}

type output struct {
	data     []byte
	rejected bool
}

func (o *output) Write(data []byte) (int, error) {
	if o.rejected || len(o.data) != 0 || len(data) == 0 || len(data) > 1<<20 {
		o.rejected = true
		return 0, ErrObservation
	}
	o.data = bytes.Clone(data)
	return len(data), nil
}

// Check probes the owner's short-lived reader and rejects any bytes
// released to the other tenant. It never loads a general kubeconfig.
func (a Access) Check(ctx context.Context, m Milestone) error {
	if a.Owner == nil || a.Foreign == nil || a.Project == "" || a.SystemUID == "" || !digest.MatchString(a.CASHA256) || m.Deleted || m.Workers != 2 || m.Cluster == "" || m.Request == "" {
		return ErrObservation
	}
	req := delivery.AccessRequest{Kind: workloadKind, Tenant: m.Key.Namespace, Namespace: m.Key.Namespace, Name: m.Key.Name, Project: a.Project, ClusterUID: types.UID(m.Cluster)}
	var bad, ok output
	defer func() { clear(bad.data); clear(ok.data) }()
	if !errors.Is(a.Foreign(ctx, req, &bad), delivery.ErrAccessDenied) || bad.rejected || len(bad.data) > 0 {
		return ErrObservation
	}
	if a.Owner(ctx, req, &ok) != nil || ok.rejected || len(ok.data) == 0 {
		return ErrObservation
	}
	return a.verify(ctx, ok.data)
}

func (a Access) verify(ctx context.Context, data []byte) error {
	var conf cfg.Config
	unknown, err := strict.UnmarshalStrict(data, &conf)
	if err != nil || len(unknown) > 0 || conf.Kind != "Config" || conf.APIVersion != "v1" || len(conf.Contexts) != 1 || len(conf.AuthInfos) != 1 || len(conf.Clusters) != 1 {
		return ErrObservation
	}
	c, r, user := conf.Clusters[0], conf.Contexts[0], conf.AuthInfos[0]
	ip, err := netip.ParseAddrPort(strings.TrimPrefix(a.Server, "https://"))
	if err != nil || !ip.Addr().Is4() || !ip.Addr().IsPrivate() || ip.Port() != 6443 || a.Server != "https://"+ip.String() || c.Cluster.Server != a.Server || c.Name != "workload" || r.Name != c.Name || r.Name != conf.CurrentContext || r.Context.Cluster != c.Name || r.Context.AuthInfo != user.Name || user.Name != "reader" {
		return ErrObservation
	}
	ca, token := c.Cluster.CertificateAuthorityData, user.AuthInfo.Token
	if u.Digest(ca) != a.CASHA256 || token == "" || strings.ContainsAny(token, " \r\n\t") || !reflect.DeepEqual(c.Cluster, cfg.Cluster{Server: a.Server, CertificateAuthorityData: ca}) || !reflect.DeepEqual(user.AuthInfo, cfg.AuthInfo{Token: token}) || !reflect.DeepEqual(r.Context, cfg.Context{Cluster: c.Name, AuthInfo: user.Name}) || len(conf.Extensions) != 0 {
		return ErrObservation
	}
	return a.checkIdentity(ctx, ca, token)
}

func (a Access) checkIdentity(ctx context.Context, ca []byte, token string) error {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return ErrObservation
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	defer tr.CloseIdleConnections()
	config := &rest.Config{Host: a.Server, BearerToken: token, Transport: tr, Timeout: 10 * time.Second, WarningHandler: rest.NoWarnings{}}
	hc, err := rest.HTTPClientFor(config)
	if err != nil {
		return ErrObservation
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	k, err := kubernetes.NewForConfigAndClient(config, hc)
	if err != nil {
		return ErrObservation
	}
	who, err := k.AuthenticationV1().SelfSubjectReviews().Create(ctx, &auth.SelfSubjectReview{}, meta.CreateOptions{})
	if err != nil || who.Status.UserInfo.Username != "system:serviceaccount:capz-access:reader" {
		return ErrObservation
	}
	ns, err := k.CoreV1().Namespaces().Get(ctx, meta.NamespaceSystem, meta.GetOptions{})
	if err != nil || ns.UID != a.SystemUID || ns.DeletionTimestamp != nil {
		return ErrObservation
	}
	return nil
}

// Normal requires a real access round before scaling. The resolver can
// only be called after independent confirmation of the first 1+2 workload.
func Normal(ctx context.Context, j Journey, resolve func(context.Context, Milestone) (Access, error)) (Milestone, error) {
	if resolve == nil || !j.valid() {
		return Milestone{}, ErrChanged
	}
	observe := j.Inspect
	j.Inspect = func(ctx context.Context, m Milestone) error {
		if observe(ctx, m) != nil {
			return ErrObservation
		}
		if m.Workers != 2 || m.Deleted {
			return nil
		}
		a, err := resolve(ctx, m)
		if err != nil {
			return ErrObservation
		}
		return a.Check(ctx, m)
	}
	return j.Execute(ctx)
}
