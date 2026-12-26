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

package delivery_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"strings"
	"testing"
	"time"

	strict "sigs.k8s.io/json"

	d "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/templates/kubeadm"
)

func data(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func decode(t *testing.T, b []byte, out any) {
	t.Helper()
	if issues, err := strict.UnmarshalStrict(b, out); err != nil || len(issues) > 0 {
		t.Fatal(err, issues)
	}
}

func approved(t *testing.T) (d.Request, d.Approvals) {
	t.Helper()
	var r d.Request
	var a d.Approvals
	decode(t, data(t, "testdata/request.json"), &r)
	decode(t, data(t, "testdata/approvals.json"), &a)
	if !a.Artifact.Synthetic || !a.Catalog.Synthetic || time.Now().Before(a.ValidUntil) {
		t.Fatal("fixture must be synthetic and expired")
	}
	// Simulate a trusted, current snapshot only for this test.
	a.ValidUntil = time.Now().Add(time.Hour)
	a.Artifact.Synthetic, a.Catalog.Synthetic = false, false
	return r, a
}

func TestPreflightTemplate(t *testing.T) {
	r, a := approved(t)
	vars, err := d.Preflight(t.Context(), r, a)
	if err != nil {
		t.Fatal(err)
	}
	var expected map[string]string
	decode(t, data(t, "../../templates/kubeadm/example.json"), &expected)
	expected["ZSTACK_ENDPOINT_HOST"] = r.Endpoint.Host
	if !maps.Equal(vars, expected) {
		t.Fatal("unexpected template variables")
	}
	template := data(t, "../../templates/cluster-template.yaml")
	if a.TemplateDigest != fmt.Sprintf("sha256:%x", sha256.Sum256(template)) {
		t.Fatal("fixture template drift")
	}
	if _, err := kubeadm.Render(template, vars); err != nil {
		t.Fatal(err)
	}
	a.Endpoint.ApprovedClusterUID = "existing"
	for _, available := range []bool{true, false} {
		a.Endpoint.Available = available
		replay, err := d.Preflight(t.Context(), r, a)
		if err != nil || !maps.Equal(replay, vars) {
			t.Fatal("replay must preserve the exact plan")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if out, err := d.Preflight(ctx, r, a); !errors.Is(err, context.Canceled) || out != nil {
		t.Fatal("cancelled plan")
	}
}

func TestAdmissionDecisionTable(t *testing.T) {
	var cases struct {
		Preflight []struct {
			ID, Field, Result string
			Set, ContextSet   map[string]any
		}
	}
	if err := json.Unmarshal(data(t, "../../test/fixtures/admission/cases.json"), &cases); err != nil || len(cases.Preflight) < 20 {
		t.Fatal("invalid decision table")
	}
	for _, tc := range cases.Preflight {
		t.Run(tc.ID, func(t *testing.T) {
			r, a := approved(t)
			var input map[string]any
			decode(t, data(t, "testdata/request.json"), &input)
			for path, v := range tc.Set {
				if obj, key, nested := strings.Cut(path, "."); nested {
					input[obj].(map[string]any)[key] = v
				} else {
					input[obj] = v
				}
			}
			for k, v := range tc.ContextSet {
				if k != "catalog.verifiedInFixture" || v != false {
					t.Fatal("unknown context mutation")
				}
				a.Artifact.BuildOutput.OfflineInitAndJoin = false
			}
			b, err := json.Marshal(input)
			if err != nil {
				t.Fatal(err)
			}
			decode(t, b, &r)
			vars, err := d.Preflight(t.Context(), r, a)
			if tc.Result == "Accept" {
				if err != nil || vars == nil {
					t.Fatal("unexpected rejection", err)
				}
				return
			}
			var failure *d.FieldError
			if vars != nil || !errors.As(err, &failure) || failure.Field != tc.Field || failure.Reason != tc.Result {
				t.Fatalf("want %s at %s, got %v", tc.Result, tc.Field, err)
			}
		})
	}
}

func TestPreflightEvidence(t *testing.T) {
	const (
		release  = "nodeRelease"
		endpoint = "endpoint.host"
		cni      = "network.cni"
		unsafe   = "sensitive\nvalue"
	)
	for _, tc := range []struct {
		name, field string
		change      func(*d.Request, *d.Approvals)
	}{
		{"missing principal", "principal", func(_ *d.Request, a *d.Approvals) { a.Principal = "" }},
		{"recreated SA", "principal", func(_ *d.Request, a *d.Approvals) { a.Principal = "system:serviceaccount:ns:sa"; a.PrincipalUID = "" }},
		{"expired", "validUntil", func(_ *d.Request, a *d.Approvals) { a.ValidUntil = time.Time{} }},
		{"missing template", "templateDigest", func(_ *d.Request, a *d.Approvals) { a.TemplateDigest = "" }},
		{"unregistered name", "name", func(r *d.Request, _ *d.Approvals) { r.Name = unsafe }},
		{"namespace", "namespace", func(r *d.Request, _ *d.Approvals) { r.Namespace = unsafe }},
		{"platform", "platform", func(r *d.Request, a *d.Approvals) { r.Platform = "zsvirt"; a.Platform = r.Platform }},
		{"project", "project", func(r *d.Request, a *d.Approvals) { r.Project = unsafe; a.Project = r.Project }},
		{"unverified", "connectionSecret", func(_ *d.Request, a *d.Approvals) { a.ConnectionVerified = false }},
		{"wrong datasource", "connectionSecret", func(_ *d.Request, a *d.Approvals) { a.DataSource = "nocloud" }},
		{"other scope", release, func(_ *d.Request, a *d.Approvals) { a.ConnectionID = "other-connection" }},
		{"synthetic", release, func(_ *d.Request, a *d.Approvals) { a.Artifact.Synthetic = true }},
		{"duplicate import", release, func(_ *d.Request, a *d.Approvals) {
			a.Catalog.Imports = append(a.Catalog.Imports, a.Catalog.Imports[0])
		}},
		{"removed image", release, func(_ *d.Request, a *d.Approvals) { a.Catalog.Imports = nil }},
		{"untrusted import", release, func(_ *d.Request, a *d.Approvals) { a.Artifact.PlatformImport.ImageID = unsafe }},
		{"role mismatch", release, func(_ *d.Request, a *d.Approvals) { delete(a.Artifact.Roles, "join") }},
		{"different offering", "workers.offering", func(r *d.Request, _ *d.Approvals) { r.Workers.Offering = r.ControlPlane.Offering }},
		{"undersized disk", "controlPlane.rootDiskGiB", func(r *d.Request, a *d.Approvals) { r.ControlPlane.RootDiskGiB = 1; a.ControlPlane.RootDiskGiB = 1 }},
		{"mode", "endpoint.mode", func(r *d.Request, _ *d.Approvals) { r.Endpoint.Mode = "external" }},
		{"port", "endpoint.port", func(r *d.Request, _ *d.Approvals) { r.Endpoint.Port = 443 }},
		{"other IP", endpoint, func(r *d.Request, _ *d.Approvals) { r.Endpoint.Host = "10.20.0.22" }},
		{"foreign owner", endpoint, func(_ *d.Request, a *d.Approvals) { a.Endpoint.Available = false }},
		{"ambiguous", endpoint, func(_ *d.Request, a *d.Approvals) { a.Endpoint.ApprovedClusterUID = " " }},
		{"no SAN", endpoint, func(_ *d.Request, a *d.Approvals) { a.Endpoint.SANVerified = false }},
		{"gateway", endpoint, func(r *d.Request, a *d.Approvals) { a.Network.Ranges[0].Gateway = r.Endpoint.Host }},
		{"other network", "network.id", func(_ *d.Request, a *d.Approvals) { a.Network.Ranges[0].NetworkID = "other-network" }},
		{"unmeasured MTU", cni, func(_ *d.Request, a *d.Approvals) { a.Network.MeasuredPathMTU = 0 }},
		{"route overlap", cni, func(r *d.Request, a *d.Approvals) { a.Network.Routes = []string{r.Network.PodCIDR} }},
		{"missing image", cni, func(_ *d.Request, a *d.Approvals) { a.Inventory.Images = a.Inventory.Images[:2] }},
		{"manifest changed", cni, func(_ *d.Request, a *d.Approvals) { a.Inventory.Images[0].Manifest = unsafe }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, a := approved(t)
			tc.change(&r, &a)
			vars, err := d.Preflight(t.Context(), r, a)
			var failure *d.FieldError
			if vars != nil || !errors.As(err, &failure) || failure.Field != tc.field || failure.Reason == "" || strings.Contains(err.Error(), unsafe) {
				t.Fatalf("expected sanitized failure at %s, got %v", tc.field, err)
			}
		})
	}
}
