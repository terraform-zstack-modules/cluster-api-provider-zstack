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
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	strict "sigs.k8s.io/json"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/approval"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/frontend"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/lease"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/pool"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/retirement"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/webhook"
)

// Config is mounted read-only by the operator. Secret values and TLS
// material are never parsed from a user-supplied CR or from flags.
type Config struct {
	AllowCancellationRoute                                                                                                     bool
	Management                                                                                                                 delivery.ManagementTarget
	GatewayJournal, ProbeJournal                                                                                               string
	RegistrationUID, EnrollmentUID, ResizeUID, MaintenanceUID, CleanupUID, PolicyUID, EvidenceUID, GuestEvidenceUID, CancelUID types.UID
	Owner                                                                                                                      webhook.RequestOwner
	SubmitName, SubmitUID, ScaleName, ScaleUID                                                                                 string
	Site                                                                                                                       gateway.Site
	Binding                                                                                                                    webhook.SiteBinding
	GatewayURL, GatewaySPKI, ListenerURL, ImageID                                                                              string
}

type Prepared struct {
	Config
	Entry     Entry
	Authority Authority
	Service   gateway.Service
	Listener  frontend.Credentials
	Lease     lease.Manager
	Access    Access
}

func files(dir string, names ...string) ([][]byte, error) {
	result := make([][]byte, 0, len(names))
	for _, name := range names {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || len(b) == 0 || len(b) > 4<<20 {
			return nil, errChanged
		}
		result = append(result, b)
	}
	return result, nil
}

func credentials(dir, name string) (frontend.Credentials, error) {
	var id frontend.Credentials
	f, err := files(dir, name+".ca", name+".crt", name+".key")
	if err != nil {
		return id, errChanged
	}
	defer clear(f[2])
	id.Roots = x509.NewCertPool()
	id.Certificate, err = tls.X509KeyPair(f[1], f[2])
	if err != nil || !id.Roots.AppendCertsFromPEM(f[0]) || !id.Valid() {
		return frontend.Credentials{}, errChanged
	}
	return id, nil
}

func (s Config) valid(ns string) bool {
	unique := map[string]bool{}
	for _, v := range []string{ns, s.Site.Scope.Namespace, s.GatewayJournal, s.ProbeJournal} {
		if v == "" || unique[v] {
			return false
		}
		unique[v] = true
	}
	if slices.Contains([]types.UID{s.RegistrationUID, s.EnrollmentUID, s.ResizeUID, s.MaintenanceUID, s.CleanupUID, s.PolicyUID, s.EvidenceUID, s.GuestEvidenceUID, s.CancelUID, s.Management.SystemUID}, "") {
		return false
	}
	return s.Binding.PolicyUID != "" && s.Binding.PolicyUID == s.Owner.PolicyUID && s.Binding.ConnectionID == s.Owner.ConnectionID &&
		s.Binding.ConnectionID == s.Site.Scope.ConnectionID && s.Binding.ConnectionID != "" && s.Binding.PolicyGeneration > 0 &&
		s.Binding.CredentialResourceVersion != "" && s.Owner.Principal != "" && s.SubmitName != "" && s.SubmitUID != "" && s.SubmitName != s.ScaleName && s.SubmitUID != s.ScaleUID && s.Owner.PrincipalUID != "" && s.ScaleName != "" && s.ScaleUID != "" && s.ImageID != "" &&
		s.Management.Server != "" && s.Management.CASHA256 != "" && s.ListenerURL != "" && s.GatewayURL != ""
}

func Prepare(api client.Client, ns, dir string) (Prepared, error) {
	var s Config
	if api == nil || !filepath.IsAbs(dir) {
		return Prepared{}, errChanged
	}
	assets, err := files(dir, "site.json", "template.yaml", "runtime.json")
	if err != nil {
		return Prepared{}, errChanged
	}
	if bad, err := strict.UnmarshalStrict(assets[0], &s); err != nil || len(bad) > 0 || !s.valid(ns) {
		return Prepared{}, errChanged
	}
	listener, err := credentials(dir, "listener")
	if err != nil {
		return Prepared{}, errChanged
	}
	id, err := credentials(dir, "gateway")
	if err != nil || id.Certificate.Leaf == nil || listener.Certificate.Leaf == nil || id.Certificate.Leaf.Equal(listener.Certificate.Leaf) {
		return Prepared{}, errChanged
	}
	service := gateway.Service{URL: s.GatewayURL, Roots: id.Roots, Credential: id.Certificate}
	if len(s.GatewaySPKI) != sha256.Size*2 {
		return Prepared{}, errChanged
	}
	if n, err := hex.Decode(service.ServerSPKI[:], []byte(s.GatewaySPKI)); err != nil || n != sha256.Size {
		return Prepared{}, errChanged
	}
	auth := Authority{API: api, Policy: client.ObjectKey{Namespace: ns, Name: "capz-gateway-permits"}, PolicyUID: s.PolicyUID, EnrollmentUID: s.EnrollmentUID,
		Journal: gateway.Store{API: api, Namespace: s.GatewayJournal}, Site: s.Site}
	a := approval.Resolver{Reader: api, Writer: api, SystemNamespace: ns}
	r := reg.Reconciler{Submitter: delivery.Submitter{Name: s.SubmitName, UID: s.SubmitUID}, Resolver: a, SecretUID: s.RegistrationUID, Template: assets[1], Resolve: auth.Resolve, Fence: auth.Fence}
	m := lease.Manager{Reader: api, Writer: api, SystemNamespace: ns, Authority: &a}
	scale := pool.Reconciler{Registration: r, LedgerUID: s.ResizeUID, Principal: "system:serviceaccount:" + s.Site.Scope.Namespace + ":" + s.ScaleName, PrincipalUID: s.ScaleUID}
	retire := retirement.Reconciler{API: api, Journal: r, Addresses: m, Quota: &a}
	entry := Entry{Owner: s.Owner, Namespace: s.Site.Scope.Namespace, Management: s.Management, CAPath: filepath.Join(dir, "management.ca"), SubmitTokenPath: filepath.Join(dir, "submit.token"), ScaleTokenPath: filepath.Join(dir, "scale.token"), Engine: Engine{Pool: scale, Retire: retire}}
	return Prepared{Config: s, Entry: entry, Service: service, Listener: listener, Authority: auth, Lease: m, Access: Access{API: api, Management: s.Management, ProbeNamespace: s.ProbeJournal, Lock: assets[2]}}, nil
}
