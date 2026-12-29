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
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	u "k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	strict "sigs.k8s.io/json"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	contracts "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/network"
)

type interruption struct {
	client.Client
	attempts int
}

func (c *interruption) Create(ctx context.Context, o client.Object, options ...client.CreateOption) error {
	opts := (&client.CreateOptions{}).ApplyOptions(options)
	if _, ok := o.(*u.Unstructured); !ok || len(opts.DryRun) != 0 {
		return c.Client.Create(ctx, o, options...)
	}
	c.attempts++
	if c.attempts == 4 {
		return errors.New("private-response")
	}
	if err := c.Client.Create(ctx, o, options...); err != nil {
		return err
	}
	if c.attempts == 2 {
		return errors.New("lost reply")
	}
	return nil
}

func management(t *testing.T) (client.Client, client.Client) {
	t.Helper()
	cache, err := exec.CommandContext(t.Context(), "go", "list", "-m", "-f", "{{.Dir}}", "sigs.k8s.io/cluster-api").Output()
	if err != nil {
		t.Fatal(err)
	}
	crd := func(dir, name string) string {
		return filepath.Join(strings.TrimSpace(string(cache)), dir, "config/crd/bases", name+".yaml")
	}
	env := &envtest.Environment{UseExistingCluster: new(false), ErrorIfCRDPathMissing: true,
		CRDDirectoryPaths: []string{"../../config/crd/bases",
			crd("core", "cluster.x-k8s.io_clusters"), crd("core", "cluster.x-k8s.io_machinedeployments"),
			crd("bootstrap/kubeadm", "bootstrap.cluster.x-k8s.io_kubeadmconfigtemplates"),
			crd("controlplane/kubeadm", "controlplane.cluster.x-k8s.io_kubeadmcontrolplanes")}}
	cfg, err := env.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := env.Stop(); err != nil {
			t.Error(err)
		}
	})
	actor := func(name string) client.Client {
		config := rest.CopyConfig(cfg)
		config.Impersonate = rest.ImpersonationConfig{UserName: name, UID: name + "-uid", Groups: []string{"system:masters"}}
		api, err := client.New(config, client.Options{})
		if err != nil {
			t.Fatal(err)
		}
		return api
	}
	return actor("operator-a"), actor("operator-b")
}

func fromDisk(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestSubmitReplay(t *testing.T) {
	var req Request
	var approval Approvals
	for file, out := range map[string]any{"request": &req, "approvals": &approval} {
		issues, err := strict.UnmarshalStrict(fromDisk(t, "testdata/"+file+".json"), out)
		if err != nil || len(issues) != 0 {
			t.Fatal(file, issues, err)
		}
	}
	approval.Artifact.Synthetic, approval.Catalog.Synthetic = false, false
	approval.ValidUntil = time.Now().Add(time.Hour)
	template := fromDisk(t, "../../templates/cluster-template.yaml")
	path := filepath.Join(t.TempDir(), "receipt")
	ctx := t.Context()
	api, other := management(t)
	if err := api.Create(ctx, &core.Namespace{ObjectMeta: metav1.ObjectMeta{Name: req.Namespace}}); err != nil {
		t.Fatal(err)
	}
	interrupted := &interruption{Client: api}
	bad := req
	bad.Network.ServiceCIDR = bad.Network.PodCIDR
	_, err := Submit(ctx, interrupted, bad, approval, template, path)
	if reason, ok := errors.AsType[*FieldError](err); !ok || reason.Field != "network.serviceCIDR" || interrupted.attempts != 0 {
		t.Fatalf("preflight did not reject network: %v", err)
	}
	_, err = Submit(ctx, interrupted, req, approval, template, path)
	if err != unknown || interrupted.attempts != 4 {
		t.Fatalf("expected partial result: %d %v", interrupted.attempts, err)
	}
	var saved pin
	if problems, err := strict.UnmarshalStrict(fromDisk(t, path), &saved); err != nil || len(problems) != 0 || saved.ClusterUID == "" {
		t.Fatal("missing durable pin")
	}
	result, err := Submit(ctx, api, req, approval, template, path)
	if err != nil || result.ClusterUID != saved.ClusterUID || result.Created != 4 || result.InfrastructureUID == "" ||
		result.ControlPlane.Desired != 1 || result.Workers.Desired != 2 || result.Workers.Actual != nil {
		t.Fatalf("partial replay: %+v %v", result, err)
	}
	occupied := approval
	occupied.Endpoint.Available = false
	occupied.Endpoint.ApprovedClusterUID = string(saved.ClusterUID)
	if _, err := Submit(ctx, api, req, occupied, template, path); err == nil {
		t.Fatal("accepted occupied IP without binding")
	}
	checkBound(t, api, req, approval, result)
	if _, err := Submit(ctx, api, req, approval, template, path); err == nil {
		t.Fatal("accepted stale free reservation")
	}
	approval.Endpoint.Available = false
	approval.Endpoint.ApprovedClusterUID = string(saved.ClusterUID)
	checkPool(t, api, req)
	again, err := Submit(ctx, api, req, approval, template, path)
	if err != nil || again.Created != 0 || again.ClusterUID != saved.ClusterUID || again.InfrastructureUID != result.InfrastructureUID ||
		again.Workers.Actual == nil || *again.Workers.Actual != 1 || again.Workers.Desired != 3 {
		t.Fatalf("scaled replay: %+v %v", again, err)
	}
	verifyOwnership(t, api, other, req, approval, template, path)
}

func verifyOwnership(t *testing.T, api, other client.Client, req Request, approval Approvals, template []byte, path string) {
	t.Helper()
	ctx := t.Context()
	changedRequest := req
	changedRequest.Workers.Replicas = 3
	if _, err := Submit(ctx, api, changedRequest, approval, template, path); err == nil {
		t.Fatal("accepted changed request")
	}
	second := approval
	second.Principal, second.PrincipalUID = "operator-b", "operator-b-uid"
	for _, candidate := range []Request{req, changedRequest} {
		got, err := Submit(ctx, other, candidate, second, template, path)
		if err != conflict || got.ClusterUID != "" {
			t.Fatal("owner conflict leaked identity", err)
		}
	}
	if _, err := Submit(ctx, other, req, approval, template, path); err != denied {
		t.Fatal("trusted claimed principal", err)
	}
	verify, err := Submit(ctx, api, req, approval, template, path)
	if err != nil || verify.Workers.Desired != 3 {
		t.Fatal("changed foreign scale", err)
	}
	approval.Endpoint.ApprovedClusterUID = "another-cluster"
	if _, err = Submit(ctx, api, req, approval, template, path); err == nil {
		t.Fatal("reused another reservation")
	}
	root := retrieve(t, api, req, clusterKind, req.Name)
	if err = api.Delete(ctx, root); err != nil {
		t.Fatal(err)
	}
	approval.Endpoint.Available = true
	approval.Endpoint.ApprovedClusterUID = ""
	if _, err = Submit(ctx, api, req, approval, template, path); err != receiptError {
		t.Fatal("recreated deleted cluster", err)
	}
}

func retrieve(t *testing.T, api client.Client, req Request, kind, name string) *u.Unstructured {
	t.Helper()
	obj := &u.Unstructured{}
	obj.SetGroupVersionKind(schema.GroupVersionKind{Group: capiGroup, Version: "v1beta2", Kind: kind})
	if err := api.Get(t.Context(), client.ObjectKey{Namespace: req.Namespace, Name: name}, obj); err != nil {
		t.Fatal(err)
	}
	return obj
}

func checkPool(t *testing.T, api client.Client, req Request) {
	t.Helper()
	md := retrieve(t, api, req, poolKind, req.Name+"-workers")
	if err := u.SetNestedField(md.Object, int64(3), "spec", "replicas"); err != nil {
		t.Fatal(err)
	}
	if err := api.Update(t.Context(), md); err != nil {
		t.Fatal(err)
	}
	if err := u.SetNestedField(md.Object, int64(1), "status", "replicas"); err != nil {
		t.Fatal(err)
	}
	if err := api.Status().Update(t.Context(), md); err != nil {
		t.Fatal(err)
	}
}

func checkBound(t *testing.T, api client.Client, r Request, a Approvals, s Submission) {
	t.Helper()
	obj := &u.Unstructured{}
	obj.SetGroupVersionKind(schema.GroupVersionKind{Group: "infrastructure." + capiGroup, Version: "v1alpha1", Kind: infraKind})
	if err := api.Get(t.Context(), client.ObjectKey{Namespace: r.Namespace, Name: r.Name}, obj); err != nil {
		t.Fatal(err)
	}
	binding := cluster.Binding{Policy: infra.EndpointManaged, ReservationID: a.Endpoint.ID, Endpoint: clusterv1.APIEndpoint{
		Host: r.Endpoint.Host, Port: r.Endpoint.Port}, Key: network.Key{ClusterUID: string(s.ClusterUID), NetworkID: r.Network.ID,
		Scope: contracts.Scope{Platform: contracts.Cloud, Namespace: r.Namespace, Project: r.Project, ConnectionID: a.ConnectionID}}}
	if r.Endpoint.Mode == externalTCP {
		binding.Policy = infra.EndpointExternal
		binding.ReservationID = ""
		binding.ExternalID = a.Endpoint.ExternalID
		binding.Key.Scope.Platform = contracts.Platform(r.Platform)
	}
	raw, err := binding.Encode()
	if err != nil {
		t.Fatal(err)
	}
	set(obj, infra.ClusterBindingAnnotation, raw)
	ep := map[string]any{"host": r.Endpoint.Host, "port": int64(r.Endpoint.Port)}
	if r.Endpoint.Mode != externalTCP {
		if err = u.SetNestedMap(obj.Object, ep, "spec", "controlPlaneEndpoint"); err != nil {
			t.Fatal(err)
		}
	}
	if err = api.Update(t.Context(), obj); err != nil {
		t.Fatal(err)
	}
}

func TestExternalDelivery(t *testing.T) {
	api, _ := management(t)
	ctx := t.Context()
	for _, platform := range []contracts.Platform{contracts.Cloud, contracts.ZSvirt} {
		t.Run(string(platform), func(t *testing.T) {
			var r Request
			var a Approvals
			for file, out := range map[string]any{"request": &r, "approvals": &a} {
				if issues, err := strict.UnmarshalStrict(fromDisk(t, "testdata/"+file+".json"), out); err != nil || len(issues) > 0 {
					t.Fatal(issues, err)
				}
			}
			a.Artifact.Synthetic, a.Catalog.Synthetic = false, false
			a.ValidUntil = time.Now().Add(time.Hour)
			r.Name = "test-" + string(platform)
			a.Name = r.Name
			r.Platform, a.Platform = string(platform), string(platform)
			a.Artifact.PlatformImport.Platform = platform
			a.Catalog.Imports[0].Platform = platform
			r.Endpoint.Mode, a.Endpoint.Mode = externalTCP, externalTCP
			a.Endpoint.Reserved = r.Endpoint.Host + "/32"
			a.Endpoint.PassThrough = true
			a.Endpoint.StaticIPAllowed = false
			a.Network.Ranges[0].Start = "10.20.0.100"
			if platform == contracts.Cloud {
				if err := api.Create(ctx, &core.Namespace{ObjectMeta: metav1.ObjectMeta{Name: r.Namespace}}); err != nil {
					t.Fatal(err)
				}
			} else {
				r.ControlPlane.Offering, a.ControlPlane.Offering = "", ""
				r.ControlPlane.CPU, a.ControlPlane.CPU = 4, 4
				r.ControlPlane.MemoryBytes, a.ControlPlane.MemoryBytes = 6<<30, 6<<30
			}
			for _, deny := range []func(*Request, *Approvals){
				func(_ *Request, v *Approvals) { v.Endpoint.Mode = "" },
				func(_ *Request, v *Approvals) { v.Endpoint.StaticIPAllowed = true },
				func(_ *Request, v *Approvals) { v.Endpoint.PassThrough = false },
				func(_ *Request, v *Approvals) { v.Endpoint.Reserved = "10.20.0.0/24" },
				func(q *Request, _ *Approvals) { q.ControlPlane.CPU++ },
				func(q *Request, _ *Approvals) { q.Endpoint.Mode = "firstControlPlane" },
				func(_ *Request, v *Approvals) { v.ConnectionID = "other" },
			} {
				q, v := r, a
				deny(&q, &v)
				if _, err := Preflight(ctx, q, v); err == nil {
					t.Fatal("accepted drift")
				}
			}
			path := filepath.Join(t.TempDir(), "receipt")
			template := fromDisk(t, "../../templates/cluster-template.yaml")
			made, err := Submit(ctx, api, r, a, template, path)
			if err != nil || made.Created != 7 {
				t.Fatalf("external: %+v %v", made, err)
			}
			again, err := Submit(ctx, api, r, a, template, path)
			if err != nil || again.Created != 0 || again.ClusterUID != made.ClusterUID {
				t.Fatalf("replay: %+v %v", again, err)
			}
			a.Endpoint.ApprovedClusterUID = string(made.ClusterUID)
			a.Endpoint.Available = false
			a.Endpoint.ExternalID = strings.Repeat("b", 64)
			checkBound(t, api, r, a, made)
			if replay, err := Submit(ctx, api, r, a, template, path); err != nil || replay.Created != 0 || replay.ClusterUID != made.ClusterUID {
				t.Fatalf("bound replay: %v", err)
			}
			for _, id := range []string{"", strings.Repeat("d", 64)} {
				drift := a
				drift.Endpoint.ExternalID = id
				if _, err := Submit(ctx, api, r, drift, template, path); err == nil {
					t.Fatal("accepted changed frontend")
				}
			}
			o := retrieve(t, api, r, clusterKind, r.Name)
			host, _, _ := u.NestedString(o.Object, "spec", "controlPlaneEndpoint", "host")
			if host != r.Endpoint.Host {
				t.Fatal("lost endpoint")
			}
			if platform == contracts.ZSvirt {
				obj := &u.Unstructured{}
				obj.SetGroupVersionKind(schema.GroupVersionKind{Group: "infrastructure." + capiGroup, Version: "v1alpha1", Kind: templateKind})
				if err := api.Get(ctx, client.ObjectKey{Namespace: r.Namespace, Name: r.Name + "-cp-" + r.NodeRelease}, obj); err != nil {
					t.Fatal(err)
				}
				spec, _, _ := u.NestedMap(obj.Object, "spec", "template", "spec")
				if spec["cpu"] != int64(4) || spec["memoryBytes"] != int64(6<<30) || spec["offeringID"] != nil {
					t.Fatal("invalid inline sizing")
				}
			}
		})
	}
}
