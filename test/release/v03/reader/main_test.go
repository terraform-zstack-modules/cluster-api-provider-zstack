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

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	auth "k8s.io/api/authentication/v1"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	flow "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
)

func TestAuditSink(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "audit")
	for _, flags := range []int{os.O_CREATE | os.O_WRONLY, os.O_RDWR | os.O_APPEND, os.O_WRONLY | os.O_APPEND} {
		f, err := os.OpenFile(name, flags, 0600)
		if err != nil {
			t.Fatal(err)
		}
		if auditFile(f) != (flags == os.O_WRONLY|os.O_APPEND) {
			t.Fatal("audit mode")
		}
		var out bytes.Buffer
		err = run(t.Context(), []string{dir, ownerRole}, bytes.NewBufferString("{}"), &out, f)
		if err != errUnavailable || out.Len() != 0 {
			t.Fatal("invalid request")
		}
		if err = f.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSubjects(t *testing.T) {
	p := pins{ForeignName: "second", ForeignUID: "new"}
	var s flow.Config
	s.Owner.Principal = "first"
	s.Owner.PrincipalUID = "original"
	who := auth.UserInfo{Username: "first", UID: "original"}
	if !p.matches(s, ownerRole, who) || p.matches(s, foreignRole, who) {
		t.Fatal(ownerRole)
	}
	who.UID = "new"
	if p.matches(s, ownerRole, who) || p.matches(s, foreignRole, who) {
		t.Fatal("replacement")
	}
	who.Username = "unexpected"
	if p.matches(s, foreignRole, who) {
		t.Fatal("unapproved tenant")
	}
	who.Username = "second"
	if p.matches(s, ownerRole, who) || !p.matches(s, foreignRole, who) {
		t.Fatal("other tenant")
	}
}

type lookup struct {
	client.Client
	err     error
	cluster string
}

func (l lookup) Get(_ context.Context, key client.ObjectKey, obj client.Object, _ ...client.GetOption) error {
	if key.Name != "sample" || key.Namespace != "example" {
		return errUnavailable
	}
	if l.err != nil {
		return l.err
	}
	r := obj.(*infra.ZStackClusterRequest)
	r.UID = "request"
	r.Status.ClusterUID = l.cluster
	return nil
}

func TestCrossTenantDenial(t *testing.T) {
	req := delivery.AccessRequest{Name: "sample", Namespace: "example", ClusterUID: "managed"}
	resource := schema.GroupResource{Group: infra.SchemeGroupVersion.Group, Resource: "zstackclusterrequests"}
	forbidden := apierrors.NewForbidden(resource, req.Name, nil)
	r := flow.Reader{Site: lookup{cluster: string(req.ClusterUID)}, Caller: lookup{err: forbidden}}
	if !foreignDenied(t.Context(), r, req) {
		t.Fatal("missing access denial")
	}
	for _, err := range []error{context.DeadlineExceeded, apierrors.NewNotFound(resource, req.Name), nil} {
		r.Caller = lookup{err: err}
		if foreignDenied(t.Context(), r, req) {
			t.Fatal("unproven refusal")
		}
	}
	r.Caller = lookup{err: forbidden}
	r.Site = lookup{cluster: "recreated"}
	if foreignDenied(t.Context(), r, req) {
		t.Fatal("unrelated cluster")
	}
}
