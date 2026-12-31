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

package probe

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	authentication "k8s.io/api/authentication/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/version"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
)

// Target must come from the protected workload registration. The approval and
// report are independent inputs. Neither one comes from the tenant workload.
type Target struct {
	Server, CASHA256, Version string
	ClusterUID, SystemUID     types.UID
}

var errAccess = errors.New("ProbeAccessDenied")

func (t Target) connect(ctx context.Context, ca []byte, token string) (*kubernetes.Clientset, error) {
	address, err := netip.ParseAddrPort(strings.TrimPrefix(t.Server, "https://"))
	roots := x509.NewCertPool()
	token = strings.TrimSpace(token)
	if err != nil || t.Server != "https://"+address.String() || address.Port() != 6443 || !ipv4(address.Addr().String()) ||
		t.SystemUID == "" || t.ClusterUID == "" || t.Version == "" || fmt.Sprintf("%x", sha256.Sum256(ca)) != t.CASHA256 ||
		!roots.AppendCertsFromPEM(ca) || token == "" || strings.ContainsAny(token, " \n\r\t") {
		return nil, errAccess
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	cfg := &rest.Config{Host: t.Server, BearerToken: token, Transport: transport, Timeout: 10 * time.Second,
		WarningHandler: rest.NoWarnings{}}
	hc, err := rest.HTTPClientFor(cfg)
	if err != nil {
		return nil, errAccess
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	k, err := kubernetes.NewForConfigAndClient(cfg, hc)
	if err != nil {
		return nil, errAccess
	}
	user, err := k.AuthenticationV1().SelfSubjectReviews().Create(ctx,
		&authentication.SelfSubjectReview{}, metav1.CreateOptions{})
	if err != nil || user.Status.UserInfo.Username != "system:serviceaccount:"+Namespace+":runner" {
		return nil, errAccess
	}
	return k, nil
}

func (t Target) matches(ctx context.Context, k *kubernetes.Clientset) bool {
	var v version.Info
	raw, err := k.Discovery().RESTClient().Get().AbsPath("/version").Do(ctx).Raw()
	return err == nil && json.Unmarshal(raw, &v) == nil && v.GitVersion == t.Version
}

// Run writes only into the pre-provisioned namespace. Never use a previous
// success when access fails; persist this attempt before scheduling the next.
func Run(ctx context.Context, t Target, ca []byte, token string,
	r cluster.WorkloadReport) (cluster.ProbeEvidence, error) {
	return RunTracked(ctx, t, ca, token, r, NewRound(), nil)
}

func validRound(id string) bool {
	raw, err := hex.DecodeString(id)
	return err == nil && len(raw) == 16 && hex.EncodeToString(raw) == id
}

// RunTracked accepts only a protected round ID reserved before any API write.
func RunTracked(ctx context.Context, t Target, ca []byte, token string, r cluster.WorkloadReport, id string, journal func(Receipt) error) (cluster.ProbeEvidence, error) {
	if !validRound(id) || r.ClusterUID != t.ClusterUID || r.Version != t.Version || len(r.ProbeMembers()) == 0 {
		return cluster.ProbeEvidence{}, errAccess
	}
	k, err := t.connect(ctx, ca, token)
	if err != nil || !t.matches(ctx, k) {
		return cluster.ProbeEvidence{}, errAccess
	}
	e := tracked(ctx, k.CoreV1(), t.SystemUID, r, id, journal)
	if !t.matches(ctx, k) {
		e.Result = cluster.ProbeChanged
	}
	return e, nil
}

// Recover requires an externally fenced writer. Unknown or replaced objects
// block recovery even when their names match the original round exactly.
func Recover(ctx context.Context, t Target, ca []byte, token, id string, proof []Receipt) error {
	if !validRound(id) || t.SystemUID == "" {
		return errAccess
	}
	k, err := t.connect(ctx, ca, token)
	if err != nil || !t.matches(ctx, k) {
		return errAccess
	}
	api := k.CoreV1()
	ns, err := api.Namespaces().Get(ctx, metav1.NamespaceSystem, metav1.GetOptions{})
	if err != nil || ns.UID != t.SystemUID || ns.DeletionTimestamp != nil {
		return errAccess
	}
	r := round{api: api}
	ok := true
	for _, obj := range []resource{{name: serverRole + "-" + id}, {name: clientRole + "-" + id}, {name: serverRole + "-" + id, service: true}} {
		var live metav1.Object
		if obj.service {
			live, err = api.Services(Namespace).Get(ctx, obj.name, metav1.GetOptions{})
		} else {
			live, err = api.Pods(Namespace).Get(ctx, obj.name, metav1.GetOptions{})
		}
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return errAccess
		}
		for _, p := range proof {
			if p.Name == obj.name && p.Service == obj.service {
				if obj.uid != "" && obj.uid != p.UID {
					return errAccess
				}
				obj.uid = p.UID
			}
		}
		if obj.uid == "" || obj.uid != live.GetUID() {
			ok = false
			continue
		}
		r.receipts = append(r.receipts, obj)
	}
	if !r.cleanup(ctx) || !ok {
		return errAccess
	}
	return nil
}
