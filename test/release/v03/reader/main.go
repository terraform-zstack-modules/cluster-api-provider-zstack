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

// Command reader is a trusted server-side test adapter. Only the launcher
// chooses the mounted identity. The request cannot supply a client or a URL.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	auth "k8s.io/api/authentication/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	strict "sigs.k8s.io/json"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	flow "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator"
	station "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/runtime"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
)

const ownerRole = "owner"
const foreignRole = "foreign"

type pins struct{ Namespace, BrokerName, BrokerUID, SiteName, SiteUID, ForeignName, ForeignUID string }

var errUnavailable = errors.New("AccessUnavailable")

func decode(raw []byte, value any) bool {
	extra, err := strict.UnmarshalStrict(raw, value)
	return err == nil && len(extra) == 0
}

func subject(ctx context.Context, c client.Client) (auth.UserInfo, error) {
	var review auth.SelfSubjectReview
	if c.Create(ctx, &review) != nil || review.Status.UserInfo.Username == "" || review.Status.UserInfo.UID == "" {
		return auth.UserInfo{}, errUnavailable
	}
	return review.Status.UserInfo, nil
}

func (p pins) service(ctx context.Context, t delivery.ManagementTarget,
	dir, name, uid, file string) (client.Client, error) {
	if !strings.HasPrefix(name, "system:serviceaccount:"+p.Namespace+":") {
		return nil, errUnavailable
	}
	c, err := t.Connect(ctx, filepath.Join(dir, "management.ca"), filepath.Join(dir, file))
	if err != nil {
		return nil, errUnavailable
	}
	who, err := subject(ctx, c)
	if err != nil || who.Username != name || who.UID != uid {
		return nil, errUnavailable
	}
	return c, nil
}

func caller(ctx context.Context, t delivery.ManagementTarget, site client.Client,
	dir, role string) (client.Client, auth.UserInfo, error) {
	var empty auth.UserInfo
	ca, err := os.ReadFile(filepath.Join(dir, "management.ca"))
	roots := x509.NewCertPool()
	if err != nil || fmt.Sprintf("sha256:%x", sha256.Sum256(ca)) != t.CASHA256 || !roots.AppendCertsFromPEM(ca) {
		return nil, empty, errUnavailable
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, role+".crt"), filepath.Join(dir, role+".key"))
	if err != nil {
		return nil, empty, errUnavailable
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: roots, MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert},
	}}
	cfg := &rest.Config{Host: t.Server, Timeout: 12 * time.Second, Transport: tr, WarningHandler: rest.NoWarnings{}}
	hc, err := rest.HTTPClientFor(cfg)
	if err != nil {
		return nil, empty, errUnavailable
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c, err := client.New(cfg, client.Options{HTTPClient: hc, Scheme: site.Scheme()})
	if err != nil {
		return nil, empty, errUnavailable
	}
	who, err := subject(ctx, c)
	if err != nil || strings.HasPrefix(who.Username, "system:") {
		return nil, empty, errUnavailable
	}
	return c, who, nil
}

func prepare(ctx context.Context, dir, role string) (flow.Reader, error) {
	var empty flow.Reader
	var p pins
	var s flow.Config
	for name, data := range map[string]any{"reader.json": &p, "site.json": &s} {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || !decode(raw, data) {
			return empty, errUnavailable
		}
	}
	if p.Namespace == "" || p.BrokerName == p.SiteName || p.BrokerUID == p.SiteUID {
		return empty, errUnavailable
	}
	site, err := p.service(ctx, s.Management, dir, p.SiteName, p.SiteUID, "site.token")
	if err != nil {
		return empty, err
	}
	broker, err := p.service(ctx, s.Management, dir, p.BrokerName, p.BrokerUID, "broker.token")
	if err != nil {
		return empty, err
	}
	user, who, err := caller(ctx, s.Management, site, dir, role)
	if err != nil || !p.matches(s, role, who) {
		return empty, errUnavailable
	}
	control, err := station.Open(site, registration.Store{Reader: site}, p.Namespace, dir)
	if err != nil || control.Store.CurrentPublication == nil {
		return empty, errUnavailable
	}
	return flow.Reader{Site: site, Broker: broker, Caller: user, Management: s.Management,
		Namespace: p.Namespace, ProbeNamespace: s.ProbeJournal, RegistrationUID: s.RegistrationUID,
		BrokerName: p.BrokerName, BrokerUID: p.BrokerUID, Current: control.Store.CurrentPublication}, nil
}

func (p pins) matches(s flow.Config, role string, who auth.UserInfo) bool {
	if role == ownerRole {
		return who.Username == s.Owner.Principal && who.UID == s.Owner.PrincipalUID
	}
	return role == foreignRole && who.Username == p.ForeignName && who.UID == p.ForeignUID &&
		who.Username != s.Owner.Principal && who.UID != s.Owner.PrincipalUID
}

// Require an independent API authorization failure against the same live
// request. Transport errors and absent requests do not prove isolation.
func foreignDenied(ctx context.Context, r flow.Reader, req delivery.AccessRequest) bool {
	key := client.ObjectKey{Namespace: req.Namespace, Name: req.Name}
	var obj, other infra.ZStackClusterRequest
	if r.Site.Get(ctx, key, &obj) != nil || obj.UID == "" || obj.DeletionTimestamp != nil ||
		obj.Status.ClusterUID != string(req.ClusterUID) {
		return false
	}
	return apierrors.IsForbidden(r.Caller.Get(ctx, key, &other))
}

func auditFile(f *os.File) bool {
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
		return false
	}
	flags, err := unix.FcntlInt(f.Fd(), unix.F_GETFL, 0)
	return err == nil && flags&unix.O_APPEND != 0 && flags&unix.O_ACCMODE == unix.O_WRONLY
}

func run(ctx context.Context, args []string, in io.Reader, out io.Writer, audit *os.File) error {
	if len(args) != 2 || !filepath.IsAbs(args[0]) || args[1] != ownerRole && args[1] != foreignRole || !auditFile(audit) {
		return errUnavailable
	}
	st, err := os.Lstat(args[0])
	if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return errUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(in, 4097))
	var req delivery.AccessRequest
	if err != nil || len(raw) > 4096 || !decode(raw, &req) || req.Kind != "workload" ||
		req.Name == "" || req.Namespace == "" || req.Tenant != req.Namespace ||
		req.Project == "" || req.ClusterUID == "" {
		return errUnavailable
	}
	r, err := prepare(ctx, args[0], args[1])
	if err != nil {
		return errUnavailable
	}
	return deliver(ctx, r, args[1], req, out, audit)
}

func deliver(ctx context.Context, r flow.Reader, role string, req delivery.AccessRequest,
	out io.Writer, audit *os.File) error {
	logged, failed := false, false
	r.Audit = func(e delivery.AccessEvent) error {
		if json.NewEncoder(audit).Encode(e) != nil || audit.Sync() != nil {
			failed = true
			return errUnavailable
		}
		logged = true
		return nil
	}
	var b bytes.Buffer
	defer func() { clear(b.Bytes()) }()
	err := r.Download(ctx, req, &b)
	if failed || !logged {
		return errUnavailable
	}
	if err != nil {
		if errors.Is(err, delivery.ErrAccessDenied) && b.Len() == 0 &&
			(role == ownerRole || foreignDenied(ctx, r, req)) {
			return delivery.ErrAccessDenied
		}
		return errUnavailable
	}
	if role != ownerRole || b.Len() == 0 {
		return errUnavailable
	}
	if n, e := out.Write(b.Bytes()); e != nil || n != b.Len() {
		return errUnavailable
	}
	return nil
}

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	err := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.NewFile(3, "audit"))
	cancel()
	if errors.Is(err, delivery.ErrAccessDenied) {
		_, _ = os.Stderr.WriteString("AccessDenied\n")
		os.Exit(3)
	}
	if err != nil {
		_, _ = os.Stderr.WriteString("AccessUnavailable\n")
		os.Exit(1)
	}
}
