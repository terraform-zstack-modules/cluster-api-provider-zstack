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
	"crypto/rand"
	"errors"
	"io"
	"net/netip"
	"strings"
	"time"

	auth "k8s.io/api/authentication/v1"
	access "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/workload"
)

type AccessRequest struct {
	Kind       string    `json:"kind"`
	Tenant     string    `json:"tenant"`
	Namespace  string    `json:"namespace"`
	Name       string    `json:"name"`
	Project    string    `json:"project"`
	ClusterUID types.UID `json:"clusterUID"`
}

// AccessGrant is a protected decision for one authenticated operations account.
// Neither the caller's identity nor a Secret name comes from the request.
type AccessGrant struct {
	ExternalID string         `json:"externalID,omitempty"`
	Platform   infra.Platform `json:"platform,omitempty"`
	AccessRequest
	Principal         string    `json:"principal"`
	PrincipalUID      string    `json:"principalUID"`
	ManagementUID     types.UID `json:"managementUID"`
	InfrastructureUID types.UID `json:"infrastructureUID"`
	KCPUID            types.UID `json:"kcpUID"`
	SecretUID         types.UID `json:"secretUID"`
	ConnectionID      string    `json:"connectionID"`
	Server            string    `json:"server"`
	CASHA256          string    `json:"caSHA256"`
	SystemUID         types.UID `json:"systemUID,omitempty"`
	ValidUntil        time.Time `json:"validUntil"`
}

type AccessEvent struct {
	ID        string    `json:"id"`
	Time      time.Time `json:"time"`
	Principal string    `json:"principalDigest"`
	Target    string    `json:"targetDigest"`
	Result    string    `json:"result"`
}

type AccessBroker struct {
	API        client.Client
	Management ManagementTarget
	CA         []byte
	Grant      func() (AccessGrant, error)
	Audit      func(AccessEvent) error
}

var ErrAccessDenied = errors.New("WorkloadAccessDenied")

// Download writes only to a trusted process. No caller may retain the borrowed
// byte slice. A durable authorization event precedes any possible disclosure.
func (b AccessBroker) Download(ctx context.Context, r AccessRequest, out io.Writer) error {
	if b.Audit == nil {
		return ErrAccessDenied
	}
	event := AccessEvent{ID: rand.Text(), Target: fingerprint(r)}
	record := func(result string) error {
		event.Time = time.Now().UTC()
		event.Result = result
		return b.Audit(event)
	}
	result := "Denied"
	if b.API != nil && b.Grant != nil && out != nil {
		g, err := b.Grant()
		if b.identity(ctx, g, &event) && err == nil && b.valid(g, r) {
			err = b.export(ctx, g, func(data []byte) error {
				if record("Authorized") != nil || !b.current(g) || ctx.Err() != nil {
					return ErrAccessDenied
				}
				result = "OutputFailed"
				if n, err := out.Write(data); err != nil || n != len(data) {
					return ErrAccessDenied
				}
				result = "Delivered"
				return nil
			})
			if err == nil && result == "Delivered" {
				if record(result) != nil {
					return ErrAccessDenied
				}
				return nil
			}
		}
	}
	_ = record(result)
	return ErrAccessDenied
}

func (b AccessBroker) valid(g AccessGrant, r AccessRequest) bool {
	ip, err := netip.ParseAddrPort(strings.TrimPrefix(g.Server, "https://"))
	return err == nil && g.Server == "https://"+ip.String() && ip.Addr().Is4() && ip.Port() != 0 &&
		g.Server != b.Management.Server && b.Management.Server != "" && b.Management.SystemUID != "" &&
		g.ManagementUID == b.Management.SystemUID && g.SystemUID != g.ManagementUID &&
		hashPattern.MatchString(b.Management.CASHA256) && g.CASHA256 != b.Management.CASHA256 && len(b.CA) > 0 && digest(b.CA) == g.CASHA256 &&
		g.AccessRequest == r && r.Kind == "workload" && strings.TrimSpace(r.Tenant) != "" && strings.TrimSpace(r.Project) != "" &&
		len(validation.IsDNS1123Label(r.Namespace)) == 0 && len(validation.IsDNS1123Label(r.Name)) == 0 &&
		r.ClusterUID != "" && g.InfrastructureUID != "" && g.KCPUID != "" && g.SecretUID != "" && g.ConnectionID != "" && time.Now().Before(g.ValidUntil)
}

func (b AccessBroker) current(g AccessGrant) bool {
	latest, err := b.Grant()
	latest.ValidUntil = latest.ValidUntil.UTC()
	g.ValidUntil = g.ValidUntil.UTC()
	return err == nil && latest == g && time.Now().Before(g.ValidUntil)
}

func (b AccessBroker) identity(ctx context.Context, g AccessGrant, event *AccessEvent) bool {
	who := &auth.SelfSubjectReview{}
	if b.API.Create(ctx, who) != nil {
		return false
	}
	u := who.Status.UserInfo
	if event != nil {
		event.Principal = fingerprint([]string{u.Username, u.UID})
	}
	return strings.HasPrefix(u.Username, "system:serviceaccount:") && u.Username == g.Principal && u.UID != "" && u.UID == g.PrincipalUID
}

func (b AccessBroker) allowed(ctx context.Context, g AccessGrant) bool {
	if !b.current(g) || !b.identity(ctx, g, nil) {
		return false
	}
	// A general Secret reader is not an acceptable delivery identity.
	const getVerb = "get"
	for _, verb := range []string{getVerb, "list", "watch"} {
		check := &access.SelfSubjectAccessReview{}
		check.Spec.ResourceAttributes = &access.ResourceAttributes{Namespace: g.Namespace, Resource: "secrets", Verb: verb}
		if b.API.Create(ctx, check) != nil || check.Status.Allowed || check.Status.EvaluationError != "" {
			return false
		}
	}
	for _, grant := range []struct{ group, resource, name string }{
		{capiGroup, "clusters", g.Name}, {"infrastructure." + capiGroup, "zstackclusters", g.Name},
		{"controlplane." + capiGroup, "kubeadmcontrolplanes", g.Name + "-cp"}, {"", "secrets", g.Name + "-kubeconfig"},
	} {
		check := &access.SelfSubjectAccessReview{}
		check.Spec.ResourceAttributes = &access.ResourceAttributes{Namespace: g.Namespace, Group: grant.group, Resource: grant.resource, Verb: getVerb, Name: grant.name}
		if b.API.Create(ctx, check) != nil || !check.Status.Allowed || check.Status.Denied || check.Status.EvaluationError != "" {
			return false
		}
	}
	return true
}

func (b AccessBroker) export(ctx context.Context, g AccessGrant, send func([]byte) error) error {
	if !b.allowed(ctx, g) {
		return ErrAccessDenied
	}
	ep, _ := netip.ParseAddrPort(strings.TrimPrefix(g.Server, "https://"))
	owner := &clusterv1.Cluster{ObjectMeta: metav1.ObjectMeta{Name: g.Name, Namespace: g.Namespace, UID: g.ClusterUID}}
	owner.Spec.ControlPlaneEndpoint = clusterv1.APIEndpoint{Host: ep.Addr().String(), Port: int32(ep.Port())}
	target := &infra.ZStackCluster{ObjectMeta: metav1.ObjectMeta{Name: g.Name, Namespace: g.Namespace, UID: g.InfrastructureUID}}
	platform := g.Platform
	if platform == "" && g.ExternalID == "" {
		platform = infra.PlatformCloud
	}
	if platform != infra.PlatformCloud && platform != infra.PlatformZSVirt {
		return ErrAccessDenied
	}
	reader := workload.Reader{Management: b.API, Authorize: func(ctx context.Context, c *clusterv1.Cluster, z *infra.ZStackCluster) error {
		binding, ok, err := cluster.ReadBinding(z, c.UID)
		if err != nil || !ok || binding.ExternalID != g.ExternalID || (binding.Policy == infra.EndpointExternal && !validExternalID(g.ExternalID)) || binding.Key.Scope.ConnectionID != g.ConnectionID || z.Spec.Platform != platform || z.Spec.Project != g.Project ||
			c.Spec.ControlPlaneRef.Name != g.Name+"-cp" || binding.Endpoint != owner.Spec.ControlPlaneEndpoint || !b.current(g) {
			return ErrAccessDenied
		}
		return nil
	}}
	return reader.Deliver(ctx, owner, target, workload.AccessPin{KCPUID: g.KCPUID, SecretUID: g.SecretUID, CA: b.CA, ManagementUID: g.ManagementUID, SystemUID: g.SystemUID},
		func(data []byte) error {
			if !b.allowed(ctx, g) {
				return ErrAccessDenied
			}
			return send(data)
		})
}
