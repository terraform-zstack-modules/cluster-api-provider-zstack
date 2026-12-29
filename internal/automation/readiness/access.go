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
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	auth "k8s.io/api/authentication/v1"
	"k8s.io/apimachinery/pkg/types"
	config "k8s.io/client-go/tools/clientcmd/api/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/cni"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/readiness/probe"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
)

// Registration is a protected current lifecycle receipt, not a user grant.
// The service account in Source is the restricted management reader.
type Registration struct {
	RequestUID types.UID
	Source     delivery.AccessGrant
}

// Access always uses separate requester, site reader and restricted broker
// clients authenticated to the same pinned management API.
type Access struct {
	Caller, Reader client.Client
	Site           webhook.SiteReader
	Management     delivery.ManagementTarget
	CA             []byte
	Lookup         func(context.Context, types.UID) (Registration, error)
	Audit          func(delivery.AccessEvent) error
}

type approval struct {
	Registration
	Owner   webhook.RequestOwner
	Binding webhook.SiteBinding
	Version string
}

func (a Access) approve(ctx context.Context, req delivery.AccessRequest, who auth.UserInfo) (approval, error) {
	var obj infra.ZStackClusterRequest
	fail := delivery.ErrAccessDenied
	if req.Kind != "workload" || req.ClusterUID == "" || a.Lookup == nil || a.Caller == nil || a.Reader == nil || who.Username == "" || strings.HasPrefix(who.Username, "system:") ||
		a.Caller.Get(ctx, client.ObjectKey{Namespace: req.Namespace, Name: req.Name}, &obj) != nil || obj.UID == "" || obj.DeletionTimestamp != nil {
		return approval{}, fail
	}
	owner, err := webhook.ReadRequestOwner(&obj)
	if err != nil || owner.Principal != who.Username || owner.PrincipalUID != who.UID {
		return approval{}, fail
	}
	site, err := a.Site.Resolve(ctx, obj.Namespace, obj.Spec.IdentityRef, obj.Spec.PolicyRef, time.Now())
	if err != nil || site.Binding.PolicyUID != owner.PolicyUID || site.Binding.ConnectionID != owner.ConnectionID ||
		site.Policy.Project != req.Project || site.Policy.KubernetesVersion != obj.Spec.KubernetesVersion || time.Until(site.Policy.ValidUntil.Time) < lifetime+time.Minute {
		return approval{}, fail
	}
	reg, err := a.Lookup(ctx, req.ClusterUID)
	reg.Source.ValidUntil = reg.Source.ValidUntil.UTC()
	g := reg.Source
	if err != nil || reg.RequestUID != obj.UID || g.AccessRequest != req || g.SystemUID == "" || g.ConnectionID != owner.ConnectionID ||
		g.Platform != site.Identity.Platform || time.Until(g.ValidUntil) < lifetime+time.Minute {
		return approval{}, fail
	}
	return approval{Registration: reg, Owner: owner, Binding: site.Binding, Version: site.Policy.KubernetesVersion}, nil
}

func hash(v any) string {
	raw, _ := json.Marshal(v)
	return fmt.Sprintf("sha256:%x", sha256.Sum256(raw))
}

type sink func([]byte) (int, error)

func (s sink) Write(raw []byte) (int, error) { return s(raw) }

// Download is strictly opt-in. Only the newly constructed reader configuration
// crosses the trust boundary. The original bytes never reach the user's writer.
func (a Access) Download(ctx context.Context, req delivery.AccessRequest, out io.Writer) error {
	if a.Audit == nil {
		return delivery.ErrAccessDenied
	}
	event := delivery.AccessEvent{ID: rand.Text(), Target: hash(req)}
	record := func(result string) error { event.Time = time.Now().UTC(); event.Result = result; return a.Audit(event) }
	denied := func() error { _ = record("Denied"); return delivery.ErrAccessDenied }
	user := &auth.SelfSubjectReview{}
	if out == nil || a.Caller == nil || a.Caller.Create(ctx, user) != nil {
		return denied()
	}
	who := user.Status.UserInfo
	event.Principal = hash([]string{who.Username, who.UID})
	decision, err := a.approve(ctx, req, who)
	if err != nil {
		return denied()
	}
	current := func() (delivery.AccessGrant, error) {
		again := &auth.SelfSubjectReview{}
		if a.Caller.Create(ctx, again) != nil || again.Status.UserInfo.Username != who.Username || again.Status.UserInfo.UID != who.UID {
			return delivery.AccessGrant{}, delivery.ErrAccessDenied
		}
		now, err := a.approve(ctx, req, who)
		if err != nil || now != decision {
			return delivery.AccessGrant{}, delivery.ErrAccessDenied
		}
		return decision.Source, nil
	}
	broker := delivery.AccessBroker{API: a.Reader, Management: a.Management, CA: a.CA, Grant: current, Audit: a.Audit}
	var restricted []byte
	defer func() { clear(restricted) }()
	err = broker.Download(ctx, req, sink(func(raw []byte) (int, error) {
		restricted, err = a.restrict(ctx, decision, raw)
		if err != nil {
			return 0, delivery.ErrAccessDenied
		}
		return len(raw), nil
	}))
	if err != nil || len(restricted) == 0 || record("Authorized") != nil {
		return denied()
	}
	if _, err = current(); err != nil || ctx.Err() != nil {
		return denied()
	}
	if n, err := out.Write(restricted); err != nil || n != len(restricted) {
		_ = record("OutputFailed")
		return delivery.ErrAccessDenied
	}
	if record("Delivered") != nil {
		return delivery.ErrAccessDenied
	}
	return nil
}

func (a Access) restrict(ctx context.Context, p approval, raw []byte) ([]byte, error) {
	var source config.Config
	if json.Unmarshal(raw, &source) != nil || len(source.AuthInfos) != 1 {
		return nil, delivery.ErrAccessDenied
	}
	key := source.AuthInfos[0].AuthInfo
	defer clear(key.ClientKeyData)
	g := p.Source
	target := probe.Target{Server: g.Server, CASHA256: strings.TrimPrefix(g.CASHA256, "sha256:"), ClusterUID: g.ClusterUID, SystemUID: g.SystemUID, Version: p.Version}
	token, err := issue(ctx, a.Management, target, cni.Authority{CA: a.CA, Certificate: key.ClientCertificateData, Key: key.ClientKeyData}, viewer)
	if err != nil {
		return nil, delivery.ErrAccessDenied
	}
	return readerConfig(g.Server, a.CA, token)
}

func readerConfig(server string, ca []byte, token string) ([]byte, error) {
	const name = "workload"
	return json.Marshal(config.Config{APIVersion: "v1", Kind: "Config", CurrentContext: name,
		Clusters:  []config.NamedCluster{{Name: name, Cluster: config.Cluster{Server: server, CertificateAuthorityData: ca}}},
		AuthInfos: []config.NamedAuthInfo{{Name: viewer, AuthInfo: config.AuthInfo{Token: token}}},
		Contexts:  []config.NamedContext{{Name: name, Context: config.Context{Cluster: name, AuthInfo: viewer}}}})
}
