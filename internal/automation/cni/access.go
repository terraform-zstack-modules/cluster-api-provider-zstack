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
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"

	core "k8s.io/api/core/v1"
	"sigs.k8s.io/yaml"

	bundle "github.com/terraform-zstack-modules/cluster-api-provider-zstack/templates/addons/cni"
)

const (
	systemPath  = "/api/v1/namespaces/" + bundle.Namespace
	maxResponse = 8 << 20
)

var (
	errAbsent = errors.New("CNIObjectAbsent")
	hash      = regexp.MustCompile("^sha256:[0-9a-f]{64}$")
)

// Authority is borrowed only for this synchronous operation. The caller owns
// the buffers. Neither a client key nor a kubeconfig enters bundle.Install.
type Authority struct {
	CA, Certificate, Key []byte `json:"-"`
}

type api struct {
	client *http.Client
	plan   Plan
}

func digest(data []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(data)) }

func connect(ctx context.Context, p Plan, a Authority) (*api, error) {
	target := p.Target
	address, err := netip.ParseAddrPort(strings.TrimPrefix(target.Server, "https://"))
	if err != nil || !address.Addr().Is4() || address.Port() == 0 ||
		(!address.Addr().IsLoopback() && (!address.Addr().IsGlobalUnicast() || address.Port() != 6443)) ||
		target.Server != "https://"+address.String() || p.ClusterUID == "" || p.Management.Server == "" ||
		p.Management.Server == target.Server || p.Management.SystemUID == "" || target.SystemUID == "" ||
		string(p.Management.SystemUID) == target.SystemUID || !hash.MatchString(p.Management.CASHA256) ||
		p.Management.CASHA256 == p.CASHA256 || digest(a.CA) != p.CASHA256 {
		return nil, bundle.ErrIdentity
	}
	block, rest := pem.Decode(a.CA)
	roots := x509.NewCertPool()
	pair, err := tls.X509KeyPair(a.Certificate, a.Key)
	if err != nil || block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 ||
		!bytes.Equal(pem.EncodeToMemory(block), a.CA) || !roots.AppendCertsFromPEM(a.CA) {
		return nil, bundle.ErrIdentity
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: []tls.Certificate{pair},
	}}
	c := &api{plan: p, client: &http.Client{Transport: transport, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	if err := c.identity(ctx); err != nil {
		c.client.CloseIdleConnections()
		return nil, err
	}
	return c, nil
}

// No discovery, ambient proxy, credential plugins, redirects or automatic
// application retries. API error bodies never enter events or status.
func (c *api) call(ctx context.Context, method, path string, body, out any) error {
	var data []byte
	var err error
	if body != nil {
		data, err = json.Marshal(body)
		if err != nil {
			return bundle.ErrMaterials
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, c.plan.Target.Server+path, bytes.NewReader(data))
	if err != nil {
		return bundle.ErrIdentity
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return bundle.ErrAPI
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusNotFound:
		if method == http.MethodGet || method == http.MethodDelete {
			return errAbsent
		}
		return bundle.ErrAPI
	case http.StatusUnauthorized, http.StatusForbidden:
		return bundle.ErrPermission
	case http.StatusConflict:
		return bundle.ErrConflict
	case http.StatusOK, http.StatusCreated, http.StatusAccepted:
		if out == nil {
			return nil
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
		if err != nil || len(raw) > maxResponse || json.Unmarshal(raw, out) != nil {
			return bundle.ErrAPI
		}
		return nil
	default:
		return bundle.ErrAPI
	}
}

func (c *api) identity(ctx context.Context) error {
	var ns core.Namespace
	if err := c.call(ctx, http.MethodGet, systemPath, nil, &ns); err != nil {
		return bundle.ErrAPI
	}
	if ns.Name != bundle.Namespace || string(ns.UID) != c.plan.Target.SystemUID || ns.DeletionTimestamp != nil {
		return bundle.ErrIdentity
	}
	return nil
}

func (c *api) preflight(ctx context.Context) error {
	var version struct{ GitVersion string }
	if err := c.call(ctx, http.MethodGet, "/version", nil, &version); err != nil {
		return bundle.ErrAPI
	}
	if version.GitVersion != bundle.Version {
		return bundle.ErrIdentity
	}
	var cm core.ConfigMap
	if err := c.call(ctx, http.MethodGet, systemPath+"/configmaps/kubeadm-config", nil, &cm); err != nil {
		return bundle.ErrAPI
	}
	var config struct {
		KubernetesVersion, ControlPlaneEndpoint string
		Networking                              struct{ PodSubnet, ServiceSubnet string }
	}
	t := c.plan.Target
	if cm.Name != "kubeadm-config" || cm.Namespace != bundle.Namespace || cm.UID == "" || cm.DeletionTimestamp != nil ||
		yaml.Unmarshal([]byte(cm.Data["ClusterConfiguration"]), &config) != nil || config.KubernetesVersion != bundle.Version ||
		"https://"+config.ControlPlaneEndpoint != t.Server || config.Networking.PodSubnet != t.PodCIDR || config.Networking.ServiceSubnet != t.ServiceCIDR {
		return bundle.ErrNetwork
	}
	return nil
}
