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

// Package delivery validates administrator-approved cluster submissions.
package delivery

import (
	"context"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/util/validation"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/templates/addons/cni"
)

type Request struct {
	Namespace         string   `json:"namespace"`
	Name              string   `json:"name"`
	Platform          string   `json:"platform"`
	Project           string   `json:"project"`
	ConnectionSecret  string   `json:"connectionSecret"`
	KubernetesVersion string   `json:"kubernetesVersion"`
	NodeRelease       string   `json:"nodeRelease"`
	Network           Network  `json:"network"`
	Endpoint          Endpoint `json:"endpoint"`
	ControlPlane      Pool     `json:"controlPlane"`
	Workers           Pool     `json:"workers"`
}

type Pool struct {
	CPU         int32  `json:"cpu,omitempty"`
	MemoryBytes int64  `json:"memoryBytes,omitempty"`
	Replicas    int32  `json:"replicas"`
	Offering    string `json:"offering"`
	RootDiskGiB int32  `json:"rootDiskGiB"`
}

type Network struct {
	ID          string `json:"id"`
	NodeCIDR    string `json:"nodeCIDR"`
	PodCIDR     string `json:"podCIDR"`
	ServiceCIDR string `json:"serviceCIDR"`
	CNI         string `json:"cni"`
}

type Endpoint struct {
	Mode string `json:"mode"`
	Host string `json:"host"`
	Port int32  `json:"port"`
}

// Approvals is an independently protected, time-limited observation of one
// target. Never accept it from the request body. Submission must also verify
// caller identity, template bytes and any existing Cluster UID before writes.
type Approvals struct {
	Namespace          string           `json:"namespace"`
	Name               string           `json:"name"`
	Platform           string           `json:"platform"`
	Project            string           `json:"project"`
	ConnectionSecret   string           `json:"connectionSecret"`
	Principal          string           `json:"principal"`
	PrincipalUID       string           `json:"principalUID"`
	ValidUntil         time.Time        `json:"validUntil"`
	ConnectionID       string           `json:"connectionID"`
	ConnectionVerified bool             `json:"connectionVerified"`
	DataSource         string           `json:"dataSource"`
	WorkerCapacity     int32            `json:"workerCapacity"`
	TemplateDigest     string           `json:"templateDigest"`
	ControlPlane       Shape            `json:"controlPlane"`
	Workers            Shape            `json:"workers"`
	Network            NetworkApproval  `json:"network"`
	Endpoint           EndpointApproval `json:"endpoint"`
	ImageID            string           `json:"imageID"`
	Artifact           Artifact         `json:"artifact"`
	Catalog            Catalog          `json:"catalog"`
	Inventory          cni.Inventory    `json:"inventory"`
}

type Shape struct {
	CPU         int32  `json:"cpu,omitempty"`
	MemoryBytes int64  `json:"memoryBytes,omitempty"`
	Offering    string `json:"offering"`
	RootDiskGiB int32  `json:"rootDiskGiB"`
}

type NetworkApproval struct {
	ManagementCIDR  string          `json:"managementCIDR"`
	Ranges          []network.Range `json:"ranges"`
	Routes          []string        `json:"routes"`
	MeasuredPathMTU int             `json:"measuredPathMTU"`
	MTU             int             `json:"mtu"`
	UDP4789Verified bool            `json:"udp4789Verified"`
}

const externalTCP = "ExternalTCP"

func validExternalID(id string) bool {
	return hashPattern.MatchString("sha256:"+id) && strings.Trim(id, "0") != ""
}

type EndpointApproval struct {
	ExternalID  string `json:"externalID,omitempty"`
	Mode        string `json:"mode,omitempty"`
	Reserved    string `json:"reserved,omitempty"`
	PassThrough bool   `json:"passThrough,omitempty"`

	ID                 string `json:"id"`
	Host               string `json:"host"`
	Exclusive          bool   `json:"exclusive"`
	RouteVerified      bool   `json:"routeVerified"`
	SANVerified        bool   `json:"sanVerified"`
	StaticIPAllowed    bool   `json:"staticIPAllowed"`
	Available          bool   `json:"available"`
	ApprovedClusterUID string `json:"approvedClusterUID"`
}

// FieldError contains stable field paths and codes only, never input values.
type FieldError struct{ Field, Reason string }

func (e *FieldError) Error() string { return e.Field + ": " + e.Reason }

const (
	releaseField  = "nodeRelease"
	cniField      = "network.cni"
	hostField     = "endpoint.host"
	secretField   = "connectionSecret"
	unverified    = "UnverifiedCombination"
	scopeMismatch = "ScopeMismatch"
	combination   = "UnsupportedCombination"
)

var (
	cloudID     = regexp.MustCompile("^[a-f0-9]{32}$")
	safeProject = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._/-]*$")
)

func (r Request) checkScope(a Approvals) *FieldError {
	switch {
	case strings.TrimSpace(a.Principal) == "" || strings.HasPrefix(a.Principal, "system:serviceaccount:") && strings.TrimSpace(a.PrincipalUID) == "":
		return &FieldError{"principal", "Unauthorized"}
	case !time.Now().Before(a.ValidUntil):
		return &FieldError{"validUntil", "Expired"}
	case !hashPattern.MatchString(a.TemplateDigest):
		return &FieldError{"templateDigest", "InvalidDigest"}
	case len(validation.IsDNS1123Label(r.Namespace)) != 0 || r.Namespace != a.Namespace:
		return &FieldError{namespaceField, scopeMismatch}
	case len(validation.IsDNS1123Label(r.Name)) != 0 || r.Name != a.Name:
		return &FieldError{"name", scopeMismatch}
	case r.Platform != a.Platform || (r.Platform != string(contracts.Cloud) && (r.Platform != string(contracts.ZSvirt) || r.Endpoint.Mode != externalTCP)):
		return &FieldError{platformField, combination}
	case !safeProject.MatchString(r.Project) || r.Project != a.Project:
		return &FieldError{projectField, scopeMismatch}
	case r.ConnectionSecret != a.ConnectionSecret || len(validation.IsDNS1123Subdomain(r.ConnectionSecret)) != 0 ||
		!a.ConnectionVerified || strings.TrimSpace(a.ConnectionID) == "" || a.DataSource != "zstack":
		return &FieldError{secretField, "ConnectionUnverified"}
	}
	return nil
}

func (r Request) checkAddress(a Approvals, scope contracts.Scope) *FieldError {
	e, n := a.Endpoint, a.Network
	if r.Endpoint.Mode != externalTCP && (r.Endpoint.Mode != "firstControlPlane" || e.Mode != "" && e.Mode != r.Endpoint.Mode) {
		return &FieldError{"endpoint.mode", combination}
	}
	if !cloudID.MatchString(r.Network.ID) {
		return &FieldError{"network.id", "InvalidNetworkID"}
	}
	res := network.Reservation{Key: network.Key{Scope: scope, NetworkID: r.Network.ID}, ID: e.ID,
		Endpoint: clusterv1.APIEndpoint{Host: r.Endpoint.Host, Port: r.Endpoint.Port}, ManagementCIDR: n.ManagementCIDR,
		NodeCIDR: r.Network.NodeCIDR, PodCIDR: r.Network.PodCIDR, ServiceCIDR: r.Network.ServiceCIDR,
		Exclusive: e.Exclusive, RouteVerified: e.RouteVerified, SANVerified: e.SANVerified, StaticIPAllowed: e.StaticIPAllowed, ValidUntil: a.ValidUntil}
	if r.Endpoint.Mode == externalTCP {
		g := cloud.Grant{Target: cloud.Target{Key: res.Key, Address: e.Host}, Reserved: e.Reserved, ManagementCIDR: n.ManagementCIDR, NodeCIDR: r.Network.NodeCIDR, PodCIDR: r.Network.PodCIDR, ServiceCIDR: r.Network.ServiceCIDR}
		if e.Mode != externalTCP || e.StaticIPAllowed || !e.PassThrough || !e.Exclusive || !e.RouteVerified || !e.SANVerified || strings.TrimSpace(e.ID) == "" || r.Endpoint.Port != 6443 || g.ValidateRanges(n.Ranges) != contracts.NoFailure {
			return &FieldError{hostField, unverified}
		}
	} else if issue := network.ValidatePlan(res, n.Ranges); !issue.Ready() {
		return &FieldError{issue.Field, issue.Reason}
	}
	if r.Endpoint.Host != e.Host {
		return &FieldError{hostField, "ReservationMismatch"}
	}
	// A reservation can be bound before the first VM consumes the IP.
	// Submit checks the approved UID and the live protected binding.
	if e.ApprovedClusterUID != strings.TrimSpace(e.ApprovedClusterUID) || (!e.Available && e.ApprovedClusterUID == "") {
		return &FieldError{hostField, "AddressInUse"}
	}
	return nil
}

func (r Request) checkRelease(a Approvals, scope contracts.Scope) *FieldError {
	switch {
	case r.KubernetesVersion == "":
		return &FieldError{"kubernetesVersion", "Required"}
	case r.KubernetesVersion != cni.Version:
		return &FieldError{"kubernetesVersion", "UnknownVersion"}
	case r.Network.CNI != "calico":
		return &FieldError{cniField, combination}
	case r.NodeRelease == "":
		return &FieldError{releaseField, "Required"}
	case len(validation.IsDNS1123Label(r.NodeRelease)) != 0 || len(validation.IsDNS1123Label(r.Name+"-worker-"+r.NodeRelease)) != 0:
		return &FieldError{releaseField, "InvalidName"}
	case r.NodeRelease != a.Catalog.Approval.Version:
		return &FieldError{releaseField, "NoImageMapping"}
	case a.Artifact.Synthetic || a.Catalog.Synthetic || !cloudID.MatchString(a.ImageID):
		return &FieldError{releaseField, unverified}
	}
	selected, issue := a.Catalog.Resolve(a.Artifact, Profile{Scope: scope, ConnectionSecret: r.ConnectionSecret, NodeVersion: r.NodeRelease, ImageID: a.ImageID})
	if issue != nil || selected != a.Artifact.PlatformImport {
		return &FieldError{releaseField, unverified}
	}
	n := a.Network
	plan := cni.Target{ManagementCIDR: n.ManagementCIDR, NodeCIDR: r.Network.NodeCIDR, PodCIDR: r.Network.PodCIDR,
		ServiceCIDR: r.Network.ServiceCIDR, Routes: n.Routes, MeasuredPathMTU: n.MeasuredPathMTU, MTU: n.MTU, UDP4789Verified: n.UDP4789Verified}
	lock, err := json.Marshal(a.Inventory)
	m, d := a.Inventory.Materials["calico.yaml"], a.Artifact.BuildInput.Dependencies["calico"]
	if err != nil || a.Inventory.Architecture == "" || len(a.Inventory.Images) != 3 || len(a.Inventory.Materials) != 1 ||
		d.Version != m.Version || d.Digest != "sha256:"+m.SHA256 || d.Source != m.Source || plan.ValidatePlan(lock) != nil {
		return &FieldError{cniField, unverified}
	}
	return nil
}

func (p Pool) checkShape(field string, shape Shape, minimumBytes int64, inline bool) *FieldError {
	if p.CPU != shape.CPU || p.MemoryBytes != shape.MemoryBytes || p.Offering != shape.Offering {
		return &FieldError{field + ".offering", "OfferingUnverified"}
	}
	if p.Offering == "" && inline {
		if p.CPU < 1 || p.MemoryBytes < 1 {
			return &FieldError{field + ".cpu", "InvalidShape"}
		}
	} else if !cloudID.MatchString(p.Offering) || p.CPU != 0 || p.MemoryBytes != 0 {
		return &FieldError{field + ".offering", "OfferingUnverified"}
	}
	if p.RootDiskGiB != shape.RootDiskGiB || int64(p.RootDiskGiB)<<30 < minimumBytes {
		return &FieldError{field + ".rootDiskGiB", "InvalidDiskSize"}
	}
	return nil
}

// Preflight is pure with respect to the management and cloud APIs. A successful
// plan is input for kubeadm.Render, not permission to create VMs.
func Preflight(ctx context.Context, r Request, a Approvals) (map[string]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if issue := r.checkScope(a); issue != nil {
		return nil, issue
	}
	if list := webhook.ValidateReplicas(r.ControlPlane.Replicas, r.Workers.Replicas, a.WorkerCapacity); len(list) != 0 {
		return nil, &FieldError{list[0].Field, list[0].Detail}
	}
	scope := contracts.Scope{Platform: contracts.Platform(r.Platform), Namespace: r.Namespace, ConnectionID: a.ConnectionID, Project: r.Project}
	if issue := r.checkAddress(a, scope); issue != nil {
		return nil, issue
	}
	if issue := r.checkMaterials(a, scope); issue != nil {
		return nil, issue
	}
	vars := map[string]string{
		"CLUSTER_NAME": r.Name, "NAMESPACE": r.Namespace, "KUBERNETES_VERSION": r.KubernetesVersion,
		"CONTROL_PLANE_MACHINE_COUNT": strconv.Itoa(int(r.ControlPlane.Replicas)), "WORKER_MACHINE_COUNT": strconv.Itoa(int(r.Workers.Replicas)),
		"POD_CIDR": r.Network.PodCIDR, "SERVICE_CIDR": r.Network.ServiceCIDR,
		"ZSTACK_DATASOURCE": a.DataSource, "ZSTACK_PROJECT": r.Project, "ZSTACK_CONNECTION_SECRET": r.ConnectionSecret,
		"ZSTACK_NETWORK_ID": r.Network.ID, "ZSTACK_ENDPOINT_HOST": r.Endpoint.Host, "ZSTACK_NODE_RELEASE": r.NodeRelease, "ZSTACK_IMAGE_ID": a.ImageID,
		"ZSTACK_CP_OFFERING": r.ControlPlane.Offering, "ZSTACK_CP_DISK_GIB": strconv.Itoa(int(r.ControlPlane.RootDiskGiB)),
		"ZSTACK_WORKER_OFFERING": r.Workers.Offering, "ZSTACK_WORKER_DISK_GIB": strconv.Itoa(int(r.Workers.RootDiskGiB)),
	}
	for prefix, p := range map[string]Pool{"ZSTACK_CP": r.ControlPlane, "ZSTACK_WORKER": r.Workers} {
		if p.Offering == "" {
			vars[prefix+"_CPU"] = strconv.Itoa(int(p.CPU))
			vars[prefix+"_MEMORY_BYTES"] = strconv.FormatInt(p.MemoryBytes, 10)
		}
	}
	return vars, nil
}

func (r Request) checkMaterials(a Approvals, scope contracts.Scope) *FieldError {
	if issue := r.checkRelease(a, scope); issue != nil {
		return issue
	}
	if issue := r.ControlPlane.checkShape("controlPlane", a.ControlPlane, a.Artifact.BuildOutput.VirtualBytes, r.Endpoint.Mode == externalTCP); issue != nil {
		return issue
	}
	if issue := r.Workers.checkShape("workers", a.Workers, a.Artifact.BuildOutput.VirtualBytes, r.Endpoint.Mode == externalTCP); issue != nil {
		return issue
	}
	return nil
}

// CheckResources validates a site plan before an endpoint lease exists. This
// does not produce render inputs. Submission must run the full Preflight.
func CheckResources(ctx context.Context, r Request, a Approvals) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if issue := r.checkScope(a); issue != nil {
		return issue
	}
	if list := webhook.ValidateReplicas(r.ControlPlane.Replicas, r.Workers.Replicas, a.WorkerCapacity); len(list) != 0 {
		return &FieldError{list[0].Field, list[0].Detail}
	}
	if !cloudID.MatchString(r.Network.ID) {
		return &FieldError{"network.id", "InvalidNetworkID"}
	}
	scope := contracts.Scope{Platform: contracts.Platform(r.Platform), Namespace: r.Namespace, ConnectionID: a.ConnectionID, Project: r.Project}
	if issue := r.checkMaterials(a, scope); issue != nil {
		return issue
	}
	return nil
}
