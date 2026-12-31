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
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"time"

	configv1 "k8s.io/client-go/tools/clientcmd/api/v1"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/cni"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/readiness"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/readiness/probe"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/workload"
	bundle "github.com/terraform-zstack-modules/cluster-api-provider-zstack/templates/addons/cni"
)

// Access is scoped to a protected registration and the pinned workload CA.
// A site supplies measured network data, never a server from the requester.
type Access struct {
	API             client.Client
	Store           registration.Store
	Sessions        cluster.Sessions
	Management      delivery.ManagementTarget
	ProbeNamespace  string
	CancelCandidate func(context.Context, Binding) (netip.Addr, error)
	CancelAddress   func(context.Context, Binding) (netip.Addr, error)
	Lock            []byte
}

func (a Access) Open(ctx context.Context, b Binding, pin workload.AccessPin, target bundle.Target) (Workload, error) {
	h, l := b.History, b.Lease
	var owner capi.Cluster
	var z infra.ZStackCluster
	if a.API == nil || a.Sessions == nil || a.ProbeNamespace == "" || a.ProbeNamespace == l.Namespace ||
		a.API.Get(ctx, h.Target.Key, &owner) != nil || owner.UID != h.ClusterUID || a.API.Get(ctx, h.Target.Key, &z) != nil || z.UID != h.InfrastructureUID ||
		pin.KCPUID == "" || pin.KCPUID != h.Objects["KubeadmControlPlane/"+owner.Spec.ControlPlaneRef.Name] ||
		pin.SystemUID == "" || pin.ManagementUID != a.Management.SystemUID || pin.SystemUID == pin.ManagementUID || string(pin.SystemUID) != target.SystemUID {
		return Workload{}, errChanged
	}
	req := h.Original
	if b.Plan != nil {
		req = b.Plan.Request
	}
	if req.Endpoint.Host != l.Host || req.Endpoint.Port != l.Port || target.Server != "https://"+owner.Spec.ControlPlaneEndpoint.String() ||
		target.NodeCIDR != req.Network.NodeCIDR || target.ServiceCIDR != req.Network.ServiceCIDR || target.PodCIDR != req.Network.PodCIDR {
		return Workload{}, errChanged
	}
	scoped, err := a.Store.CheckCluster(ctx, &owner, &z)
	if err != nil {
		return Workload{}, errChanged
	}
	w := Workload{Network: cni.Plan{Target: target, Management: a.Management, ClusterUID: h.ClusterUID}, Lock: a.Lock}
	view := delivery.ViewGrant{Namespace: l.Namespace, Name: l.Name, ClusterUID: h.ClusterUID, InfrastructureUID: h.InfrastructureUID}
	w.Monitor = readiness.Monitor{API: a.API, Namespace: a.ProbeNamespace, Management: a.Management, MaxAge: time.Minute,
		Target: probe.Target{ClusterUID: h.ClusterUID, SystemUID: pin.SystemUID, Version: req.KubernetesVersion, Server: target.Server},
		Observe: func(ctx context.Context) (cluster.WorkloadReport, error) {
			return delivery.ManagedReport(ctx, a.Store, a.Sessions, view)
		}}
	w.pinCA(pin.CA)
	reader := workload.Reader{Management: a.API, Authorize: a.Store.AuthorizeWorkload}
	consume := func(raw []byte) error {
		var cfg configv1.Config
		if json.Unmarshal(raw, &cfg) != nil || len(cfg.AuthInfos) != 1 {
			return errChanged
		}
		u := cfg.AuthInfos[0].AuthInfo
		w.Authority = cni.Authority{CA: pin.CA, Certificate: u.ClientCertificateData, Key: u.ClientKeyData}
		return nil
	}
	if b.Plan == nil {
		if a.CancelAddress == nil || a.CancelCandidate == nil {
			return Workload{}, errChanged
		}
		ip, e := a.CancelCandidate(ctx, b)
		if e != nil {
			return Workload{}, errChanged
		}
		err = reader.DeliverRetiring(scoped, &owner, &z, pin, ip, a.retirementCheck(b, pin, ip), consume)
		w.Network.Target.Server = "https://" + netip.AddrPortFrom(ip, 6443).String()
	} else {
		err = reader.Deliver(scoped, &owner, &z, pin, consume)
	}
	if err != nil {
		clear(w.Authority.Key)
		return Workload{}, errChanged
	}
	return w, nil
}

func (a Access) retirementCheck(b Binding, pin workload.AccessPin, ip netip.Addr) func(context.Context) error {
	h, l := b.History, b.Lease
	return func(ctx context.Context) error {
		var request infra.ZStackClusterRequest
		if b.Plan != nil || a.CancelAddress == nil || h.Target.UID == "" || l.RequestUID != h.Target.UID || l.ClusterUID != h.ClusterUID || l.InfrastructureUID != h.InfrastructureUID ||
			l.Namespace != h.Target.Key.Namespace || l.Name != h.Target.Key.Name || a.API.Get(ctx, h.Target.Key, &request) != nil ||
			request.UID != h.Target.UID || request.DeletionTimestamp == nil || a.remember(ctx, b, pin) != nil {
			return errChanged
		}
		current, err := a.CancelAddress(ctx, b)
		if err != nil || current != ip {
			return errChanged
		}
		return nil
	}
}

// The CNI contract uses a tagged digest. The probe takes plain hex.
func (w *Workload) pinCA(ca []byte) {
	w.Monitor.Target.CASHA256 = fmt.Sprintf("%x", sha256.Sum256(ca))
	w.Network.CASHA256 = "sha256:" + w.Monitor.Target.CASHA256
}

func (w Workload) sameCA() bool {
	return len(w.Authority.CA) != 0 && w.Network.CASHA256 == "sha256:"+w.Monitor.Target.CASHA256 &&
		w.Monitor.Target.CASHA256 == fmt.Sprintf("%x", sha256.Sum256(w.Authority.CA))
}
