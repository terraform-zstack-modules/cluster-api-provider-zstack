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

package orchestrator

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/readiness"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/workload"
)

// Reader runs in a trusted service. The authenticated caller, site reader
// and cluster-scoped broker are separate clients on the same management API.
type Reader struct {
	Caller, Broker, Site      client.Client
	Namespace, ProbeNamespace string
	RegistrationUID           types.UID
	Management                delivery.ManagementTarget
	BrokerName, BrokerUID     string
	Current                   func(context.Context, string, string) bool
	Audit                     func(delivery.AccessEvent) error
}

func (r Reader) Download(ctx context.Context, req delivery.AccessRequest, out io.Writer) error {
	service := readiness.Access{Caller: r.Caller, Reader: r.Broker, Management: r.Management, Audit: r.Audit,
		Site: webhook.SiteReader{API: r.Site, SystemNamespace: r.Namespace}}
	if out == nil || r.Site == nil || r.Broker == nil || r.Caller == nil || r.Current == nil || r.Audit == nil ||
		r.Namespace == "" || r.Namespace == req.Namespace || r.ProbeNamespace == r.Namespace || r.ProbeNamespace == req.Namespace || r.ProbeNamespace == "" ||
		r.BrokerUID == "" || !strings.HasPrefix(r.BrokerName, "system:serviceaccount:") || req.Tenant != req.Namespace || req.Namespace == "" || req.ClusterUID == "" {
		return service.Download(ctx, req, nil)
	}
	original, ca, err := r.resolve(ctx, req)
	if err != nil {
		return service.Download(ctx, req, nil)
	}
	service.CA = ca
	service.Lookup = func(ctx context.Context, uid types.UID) (readiness.Registration, error) {
		current, live, err := r.resolve(ctx, req)
		if err != nil || uid != req.ClusterUID || current != original || !bytes.Equal(live, ca) {
			return readiness.Registration{}, delivery.ErrAccessDenied
		}
		return current, nil
	}
	return service.Download(ctx, req, out)
}

func (r Reader) resolve(ctx context.Context, req delivery.AccessRequest) (readiness.Registration, []byte, error) {
	var obj infra.ZStackClusterRequest
	key := client.ObjectKey{Namespace: req.Namespace, Name: req.Name}
	if r.Caller.Get(ctx, key, &obj) != nil || obj.UID == "" || obj.DeletionTimestamp != nil {
		return readiness.Registration{}, nil, delivery.ErrAccessDenied
	}
	owner, err := webhook.ReadRequestOwner(&obj)
	if err != nil || owner.PrincipalUID == "" || owner.PrincipalUID == r.BrokerUID {
		return readiness.Registration{}, nil, delivery.ErrAccessDenied
	}
	store := registration.Reconciler{Resolver: approval.Resolver{SystemNamespace: r.Namespace, Reader: r.Site}, SecretUID: r.RegistrationUID}
	h, err := store.ReadOriginal(ctx, approval.Target{Key: key, UID: obj.UID})
	if err != nil || h.ClusterUID != req.ClusterUID || h.InfrastructureUID == "" || h.Principal != owner.Principal || h.PrincipalUID != owner.PrincipalUID ||
		h.Binding.PolicyUID != owner.PolicyUID || h.Binding.ConnectionID != owner.ConnectionID || h.Frontend.Project != req.Project ||
		h.Revision == "" || !r.Current(ctx, string(obj.UID), h.Revision) {
		return readiness.Registration{}, nil, delivery.ErrAccessDenied
	}
	return r.snapshot(ctx, h, req)
}

func (r Reader) snapshot(ctx context.Context, h registration.History, req delivery.AccessRequest) (readiness.Registration, []byte, error) {
	var pin workload.AccessPin
	var cm core.ConfigMap
	id := h.Target.UID
	key := client.ObjectKey{Namespace: r.ProbeNamespace, Name: fmt.Sprintf("workload-%x", sha256.Sum256([]byte(id)))}
	a := Access{API: r.Site, ProbeNamespace: r.ProbeNamespace}
	b := Binding{History: h}
	b.Lease.RequestUID = id
	b.Lease.Namespace = req.Namespace
	if r.Site.Get(ctx, key, &cm) != nil || json.Unmarshal([]byte(cm.Data["identity"]), &pin) != nil || a.remember(ctx, b, pin) != nil ||
		pin.ManagementUID != r.Management.SystemUID || pin.KCPUID == "" || pin.KCPUID != h.Objects["KubeadmControlPlane/"+req.Name+"-cp"] ||
		pin.SecretUID == "" || pin.SystemUID == "" || len(pin.CA) == 0 || h.Frontend.Port != 6443 {
		return readiness.Registration{}, nil, delivery.ErrAccessDenied
	}
	grant := delivery.AccessGrant{AccessRequest: req, Platform: infra.Platform(h.Frontend.Platform), ExternalID: h.ExternalID,
		Principal: r.BrokerName, PrincipalUID: r.BrokerUID, ConnectionID: h.Binding.ConnectionID, InfrastructureUID: h.InfrastructureUID,
		KCPUID: pin.KCPUID, SecretUID: pin.SecretUID, ManagementUID: pin.ManagementUID, SystemUID: pin.SystemUID,
		Server: "https://" + h.Frontend.Host + ":6443", CASHA256: fmt.Sprintf("sha256:%x", sha256.Sum256(pin.CA)), ValidUntil: h.Until}
	return readiness.Registration{RequestUID: id, Source: grant}, pin.CA, nil
}
