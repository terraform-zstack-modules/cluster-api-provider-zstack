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

package nodeverify

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	coord "k8s.io/api/coordination/v1"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	a "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/hostverify"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/nodeverify/relay"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

const boot = "4f45c5b6-1c50-40fa-b431-792f583ab220"
const otherBoot = "1f45c5b6-1c50-40fa-b431-792f583ab220"

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func certificate(t *testing.T, name, uid string, usage x509.ExtKeyUsage, expired bool) tls.Certificate {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	uri, err := url.Parse("urn:capz:node:" + uid)
	must(t, err)
	cert := &x509.Certificate{SerialNumber: big.NewInt(7), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Minute), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{usage}, DNSNames: []string{name}, URIs: []*url.URL{uri}}
	if expired {
		cert.NotAfter = time.Now().Add(-time.Minute)
	}
	raw, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	must(t, err)
	leaf, err := x509.ParseCertificate(raw)
	must(t, err)
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key, Leaf: leaf}
}

type fixture struct {
	afterChallenge          func()
	grant                   Grant
	session                 Session
	site                    Site
	events                  []hostverify.Audit
	scenario                string
	opened, closed, lookups int
	requests                atomic.Int32
}

func setup(t *testing.T, platform c.Platform, scenario string, api client.Client) *fixture {
	t.Helper()
	f := &fixture{scenario: scenario}
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{core.AddToScheme, coord.AddToScheme, clusterv1.AddToScheme, infra.AddToScheme} {
		must(t, add(scheme))
	}
	scope := c.Scope{Platform: platform, Namespace: testTenant, Project: "project", ConnectionID: "connection"}
	metadata := func(name string) meta.ObjectMeta {
		return meta.ObjectMeta{Name: name, Namespace: scope.Namespace, UID: types.UID("uid-" + name)}
	}
	ref := func(kind, name string) clusterv1.ContractVersionedObjectReference {
		return clusterv1.ContractVersionedObjectReference{APIGroup: infra.GroupVersion.Group, Kind: kind, Name: name}
	}
	cluster := &clusterv1.Cluster{ObjectMeta: metadata("demo")}
	ic := &infra.ZStackCluster{ObjectMeta: metadata("infra")}
	m := &clusterv1.Machine{ObjectMeta: metadata("worker")}
	z := &infra.ZStackMachine{ObjectMeta: metadata("worker-infra")}
	cluster.Spec.InfrastructureRef = ref("ZStackCluster", ic.Name)
	m.Spec.ClusterName = cluster.Name
	m.Spec.InfrastructureRef = ref("ZStackMachine", z.Name)
	ic.OwnerReferences = []meta.OwnerReference{{APIVersion: clusterv1.GroupVersion.String(), Kind: "Cluster", Name: cluster.Name, UID: cluster.UID}}
	ic.Spec = infra.ZStackClusterSpec{Platform: infra.Platform(platform), Project: scope.Project, ConnectionSecret: "credential", NetworkID: strings.Repeat("3", 32), EndpointPolicy: infra.EndpointManaged}
	z.OwnerReferences = []meta.OwnerReference{*meta.NewControllerRef(m, clusterv1.GroupVersion.WithKind("Machine"))}
	z.Spec.MachineParameters = infra.MachineParameters{NetworkID: ic.Spec.NetworkID, ImageID: strings.Repeat("4", 32), RootDiskGiB: 40, OfferingID: "worker"}
	live := api != nil
	if live {
		ctx := t.Context()
		must(t, api.Create(ctx, &core.Namespace{ObjectMeta: meta.ObjectMeta{Name: scope.Namespace}}))
		cluster.UID = ""
		must(t, api.Create(ctx, cluster))
		ic.OwnerReferences[0].UID = cluster.UID
		ic.UID = ""
		must(t, api.Create(ctx, ic))
		m.Spec.Bootstrap.ConfigRef = clusterv1.ContractVersionedObjectReference{APIGroup: "bootstrap.cluster.x-k8s.io", Kind: "KubeadmConfig", Name: "worker"}
		m.UID = ""
		must(t, api.Create(ctx, m))
		z.OwnerReferences[0].UID = m.UID
		z.UID = ""
		must(t, api.Create(ctx, z))
	} else {
		api = fake.NewClientBuilder().WithScheme(scheme).WithObjects(cluster, ic, m, z).Build()
	}
	store := identity.BindingStore{Reader: api, Writer: api, Authorize: func(_ context.Context, r identity.Request) (identity.Registration, error) {
		return identity.Registration{Scope: scope, Tenant: testTenant, Endpoint: "https://platform.example.invalid", Credential: r.ConnectionSecret, CA: client.ObjectKey{Namespace: scope.Namespace, Name: "ca"}, VersionVerified: true}, nil
	}}
	target := identity.BindingTarget{Key: client.ObjectKeyFromObject(z), InfrastructureUID: z.UID, MachineUID: m.UID, ClusterUID: cluster.UID, Scope: scope}
	op, err := store.Ensure(t.Context(), target)
	must(t, err)
	must(t, api.Get(t.Context(), target.Key, z))
	name := "node-" + op.Binding.VMUUID
	m.Spec.ProviderID = identity.ProviderID(op.Binding)
	m.Status.NodeRef.Name = name
	z.Spec.ProviderID = m.Spec.ProviderID
	nodeUID, systemUID := f.workload(t, scheme, m, name, api, live)
	z.Annotations[infra.NodeUIDAnnotation] = string(nodeUID)
	z.Finalizers = []string{infra.MachineFinalizer}
	version := vm.DeliveryVersion{SecretUID: "private", ResourceVersion: "1", Channel: vm.UserData}
	claim := vm.CreateRecord{Parameters: z.Spec.MachineParameters, ConnectionSecret: ic.Spec.ConnectionSecret, State: vm.Claimed, Delivery: version}
	claim.Intent.Operation = op
	switch scenario {
	case "drift version":
		claim.Delivery.ResourceVersion = "2"
	case "drift secret":
		claim.Delivery.SecretUID = "other-secret"
	case "drift image":
		claim.Parameters.ImageID = strings.Repeat("7", 32)
	case "drift operation":
		claim.Intent.Operation.ID = strings.Repeat("7", 32)
	case "not claimed":
		claim.State = vm.Prepared
	}
	if scenario != "no journal" {
		raw, e := vm.EncodeCreateRecord(claim)
		must(t, e)
		z.Annotations[infra.CreateJournalAnnotation] = raw
	}

	if scenario == "wrong machine" {
		m.Spec.ProviderID = testOther
	}
	if scenario == "unregistered" {
		delete(z.Annotations, infra.NodeUIDAnnotation)
	}
	must(t, api.Update(t.Context(), z))
	must(t, api.Update(t.Context(), m))
	if live {
		m.Status.NodeRef.Name = name
		must(t, api.Status().Update(t.Context(), m))
	}
	d := vm.Delivery{Create: op, NetworkID: z.Spec.NetworkID, ImageID: z.Spec.ImageID, Version: version}
	subject := a.Subject{Delivery: d, MachineInfrastructureUID: z.UID, Account: strings.Repeat("5", 32), TagUUID: strings.Repeat("6", 32), NodeUID: nodeUID, BootID: boot}
	f.grant = Grant{Target: Target{Subject: subject, Infrastructure: target.Key}, Operation: op, Mode: Pinned, Receipt: c.NewReceipt(c.Completed, op.ID, c.NoFailure), OriginalTaskID: op.ID, Revision: "r1", SystemUID: systemUID, ValidUntil: time.Now().Add(time.Minute), FullRead: true, Access: "Gateway", ConnectionSecret: ic.Spec.ConnectionSecret}
	f.site = Site{Scope: scope, Bindings: store, Mode: Pinned}

	if scenario != "native" {
		f.endpoint(t, name)
	}
	f.session.Grant = f.grant
	f.site.Resolve = func(context.Context, Target) (Grant, error) {
		g := f.grant
		if scenario == "migration" && f.opened != 0 {
			g.Revision = "r2"
		}
		return g, nil
	}
	f.site.Open = func(context.Context, Grant) (Session, error) {
		f.opened++
		if scenario == "partial" {
			return f.session, errors.New("sensitive")
		}
		return f.session, nil
	}
	f.session.Close = func(context.Context) error {
		f.closed++
		if scenario == "close" {
			return errors.New("sensitive")
		}
		return nil
	}
	f.site.Record = func(_ context.Context, r hostverify.Audit) error {
		f.events = append(f.events, r)
		if scenario == "audit" && r.Result == "Observed" {
			return errors.New("sensitive")
		}
		return nil
	}
	return f
}

func (f *fixture) workload(t *testing.T, s *runtime.Scheme, m *clusterv1.Machine, name string, api client.Client, live bool) (types.UID, types.UID) {
	n := &core.Node{ObjectMeta: meta.ObjectMeta{Name: name, UID: testNode, Annotations: map[string]string{clusterv1.ClusterNameAnnotation: m.Spec.ClusterName, clusterv1.ClusterNamespaceAnnotation: m.Namespace, clusterv1.MachineAnnotation: m.Name}}}
	n.Spec.ProviderID = m.Spec.ProviderID
	n.Status.NodeInfo.BootID = boot
	n.Status.Addresses = []core.NodeAddress{{Type: core.NodeInternalIP, Address: nodeLoopback}}
	ns := &core.Namespace{ObjectMeta: meta.ObjectMeta{Name: "kube-system", UID: "system"}}
	renew := meta.NewMicroTime(time.Now())
	seconds := int32(40)
	l := &coord.Lease{ObjectMeta: meta.ObjectMeta{Name: name, Namespace: "kube-node-lease", OwnerReferences: []meta.OwnerReference{{APIVersion: "v1", Kind: "Node", Name: name, UID: n.UID}}},
		Spec: coord.LeaseSpec{HolderIdentity: &name, RenewTime: &renew, LeaseDurationSeconds: &seconds}}
	switch f.scenario {
	case "other cluster":
		ns.UID = testOther
	case "old boot":
		n.Status.NodeInfo.BootID = otherBoot
	case "stale":
		renew = meta.NewMicroTime(time.Now().Add(-time.Minute))
	case "replacement":
		n.UID = "new"
	case "wrong lease":
		l.OwnerReferences[0].UID = "old"
	case "wrong provider":
		n.Spec.ProviderID = testOther
	}
	if live {
		ctx := t.Context()
		must(t, api.Get(ctx, client.ObjectKey{Name: ns.Name}, ns))
		n.UID = ""
		status := n.Status
		must(t, api.Create(ctx, n))
		n.Status = status
		must(t, api.Status().Update(ctx, n))
		l.OwnerReferences[0].UID = n.UID
		must(t, api.Create(ctx, l))
		f.session.Workload = api
	} else {
		f.session.Workload = fake.NewClientBuilder().WithScheme(s).WithObjects(n, ns, l).Build()
	}
	if !live {
		return "node", "system"
	}
	return n.UID, ns.UID
}

func (f *fixture) endpoint(t *testing.T, name string) {
	t.Helper()
	uid := string(f.grant.Target.Subject.NodeUID)
	if f.scenario == "wrong cert" {
		uid = testOther
	}
	server := certificate(t, name, uid, x509.ExtKeyUsageServerAuth, f.scenario == "expired")
	manager := certificate(t, "reader", "reader", x509.ExtKeyUsageClientAuth, f.scenario == "expired client")
	f.session.Client = manager
	f.session.Roots = x509.NewCertPool()
	f.session.Roots.AddCert(server.Leaf)
	ca := x509.NewCertPool()
	ca.AddCert(manager.Leaf)
	f.grant.ServerSPKI = sha256.Sum256(server.Leaf.RawSubjectPublicKeyInfo)
	f.grant.ServerCertificate = sha256.Sum256(server.Leaf.Raw)
	f.grant.ClientCertificate = sha256.Sum256(manager.Leaf.Raw)
	pin := f.grant.ClientCertificate
	switch f.scenario {
	case "old server":
		f.grant.ServerCertificate[0] ^= 1
	case "old client":
		pin[0] ^= 1
	case "wrong key":
		f.grant.ServerSPKI[0] ^= 1
	}
	relayServer, err := relay.New(server, ca, pin)
	must(t, err)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.requests.Add(1)
		body, e := io.ReadAll(r.Body)
		ch, parseErr := wire.ParseChallenge(body, time.Now())
		if e != nil || parseErr != nil || r.RequestURI != "/capz.guest/v1" || r.Method != "POST" || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			t.Error("invalid challenge")
			return
		}
		out := wire.Response{Version: wire.Version, Nonce: ch.Nonce, BootID: boot, ObservedAt: time.Now().UTC(), Outcome: wire.Consumed, OriginalChannel: wire.Absent}
		switch f.scenario {
		case "replay":
			out.Nonce = strings.Repeat("0", 64)
		case "old response":
			out.ObservedAt = ch.IssuedAt.Add(-time.Second)
		case "wrong boot":
			out.BootID = otherBoot
		case "unknown":
			out.OriginalChannel = wire.Unknown
		case "lost":
			w.WriteHeader(503)
			return
		case testPresent:
			out.OriginalChannel = wire.Present
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	}))
	srv.TLS = relayServer.TLSConfig
	srv.Config.ErrorLog = relayServer.ErrorLog
	srv.StartTLS()
	t.Cleanup(srv.Close)
	f.grant.Endpoint = netip.MustParseAddrPort(srv.Listener.Addr().String())
}

func (f *fixture) lookup(_ context.Context, g Grant) (c.Instance, error) {
	f.lookups++
	i := c.Instance{Running: true, Protected: true, State: c.Present, Binding: g.Operation.Binding, Addresses: []string{nodeLoopback}}
	switch f.scenario {
	case "other tenant":
		i.Binding.Scope.Project = testOther
	case "reattached":
		if f.lookups > 1 {
			i.Protected = false
		}
	case "wrong address":
		i.Addresses = []string{"192.0.2.1"}
	}
	return i, nil
}
func (f *fixture) inspect(context.Context, Grant, Observation) (vm.CopyState, error) {
	if f.afterChallenge != nil {
		f.afterChallenge()
	}
	if f.scenario == "platform lost" {
		return vm.CopyUnknown, nil
	}
	return vm.CopyReadable, nil
}

func TestNodeVerification(t *testing.T) {
	for _, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
		for _, scenario := range []string{"absent", testPresent, "other tenant", "wrong address", "old response", "replay", "other cluster", "old boot", "stale", "replacement", "wrong lease", "wrong provider", "wrong machine", "wrong boot", "unknown", "lost", "migration", "partial", "close", "audit", "reattached", "unregistered", "wrong cert", "expired", "expired client", "wrong key", "old server", "old client", "platform lost", "stale session", "missing receipt", "no journal", "not claimed", "drift operation", "drift version", "drift secret", "drift image", "bad job", "stripped", "swapped", testEnhanced} {
			t.Run(string(platform)+"/"+scenario, func(t *testing.T) {
				f := setup(t, platform, scenario, nil)
				switch scenario {
				case "stripped":
					f.grant.Receipt = c.NewReceipt(c.Completed, "", c.NoFailure)
					f.session.Grant = f.grant
				case "swapped":
					f.grant.Receipt = c.NewReceipt(c.Completed, strings.Repeat("a", 32), c.NoFailure)
					f.session.Grant = f.grant
				case "bad job":
					f.grant.Receipt = c.NewReceipt(c.Completed, "bad", c.NoFailure)
					f.session.Grant = f.grant
				case "stale session":
					f.session.Grant.Revision = "old"
				case "missing receipt":
					f.grant.Receipt = c.Receipt{}
				case testEnhanced:
					f.site.Mode = Enhanced
				}
				cl, err := New(f.site)
				if scenario == testEnhanced {
					if !errors.Is(err, a.ErrGrant) {
						t.Fatal("missing independent host")
					}
					return
				}
				must(t, err)
				cl.platform = func(*identity.Pool) platformReader { return f }
				out, err := cl.Collect(t.Context(), f.grant.Target)
				last := f.events[len(f.events)-1]
				if f.opened != f.closed || len(f.events) < 2 || f.events[0].ID != last.ID || last.OperationID != f.grant.Operation.ID {
					t.Fatal("lease or audit")
				}
				if scenario == "absent" || scenario == testPresent {
					must(t, err)
					want := vm.CopyUnreadable
					if scenario == testPresent {
						want = vm.CopyReadable
					}
					if last.Result != "Observed" || out.Mode != Pinned || out.Guest != want || out.Platform != vm.CopyReadable || out.Outcome != wire.Consumed || out.AuditID != last.ID || f.lookups != 2 || f.requests.Load() != 1 {
						t.Fatal("missing evidence")
					}
				} else if err == nil || out != (Observation{}) || last.Result != "Unknown" || strings.Contains(err.Error(), "sensitive") {
					t.Fatal("unsafe fallback")
				}
			})
		}
	}
}

const (
	testNode     = "node"
	testOther    = "other"
	testPresent  = "present"
	testEnhanced = "enhanced"
)

func TestMachineConflictAfterPin(t *testing.T) {
	const provider = "provider"
	for _, field := range []string{provider, "nodeRef"} {
		t.Run(field, func(t *testing.T) {
			f := setup(t, c.Cloud, "absent", nil)
			cl, err := New(f.site)
			must(t, err)
			cl.platform = func(*identity.Pool) platformReader { return f }
			add := func() {
				g := f.grant
				ctx := t.Context()
				peer := &clusterv1.Machine{ObjectMeta: meta.ObjectMeta{Namespace: testTenant, Name: "peer", UID: "peer"}}
				peer.Spec.ClusterName = "demo"
				if field == provider {
					peer.Spec.ProviderID = identity.ProviderID(g.Operation.Binding)
				} else {
					peer.Status.NodeRef.Name = "node-" + g.Operation.Binding.VMUUID
				}
				must(t, cl.site.Bindings.Writer.Create(ctx, peer))
			}
			var expected int32
			if field == provider {
				add()
			} else {
				expected = 1
				f.afterChallenge = add
			}
			out, err := cl.Collect(t.Context(), f.grant.Target)
			if !errors.Is(err, a.ErrBinding) || out != (Observation{}) || f.requests.Load() != expected {
				t.Fatal("accepted competing owner")
			}
		})
	}
}

const testTenant = "tenant"
