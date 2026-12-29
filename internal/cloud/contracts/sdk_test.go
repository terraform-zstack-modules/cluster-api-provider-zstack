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

package contracts_test

import (
	"context"
	"reflect"
	"strings"
	"testing"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"

	zsphere "github.com/terraform-zstack-modules/zsphere-sdk-go/pkg/client"
	zsparam "github.com/terraform-zstack-modules/zsphere-sdk-go/pkg/param"
	"github.com/terraform-zstack-modules/zsphere-sdk-go/pkg/util/jsonutils"
	zstack "github.com/zstackio/zstack-sdk-go-v2/pkg/client"
	zparam "github.com/zstackio/zstack-sdk-go-v2/pkg/param"
	"github.com/zstackio/zstack-sdk-go-v2/pkg/view"
)

// Compile against the pinned SDK signatures without creating clients. The two
// submission and polling APIs differ, and neither is exposed by the contracts.
var (
	_ interface {
		CreateVmInstance(zparam.CreateVmInstanceParam) (*view.VmInstanceInventoryView, error)
		// Cloud v0.0.10 has no exported QueryJob. Wait takes a location,
		// which is not evidence that a detached task ID can be queried.
		Wait(context.Context, string, string, any) error
		GetVmInstance(string) (*view.VmInstanceInventoryView, error)
	} = (*zstack.ZSClient)(nil)

	_ interface {
		SubmitCreateVmInstance(context.Context, zsparam.CreateVmInstanceParam) (string, jsonutils.JSONObject, error)
		QueryJob(context.Context, string) (zsphere.JobResult, error)
	} = (*zsphere.ZSClient)(nil)
)

// An API field containing an SDK type or arbitrary error payload could expose
// platform responses in serialized status, even through a nested container.
func TestAPIFieldBoundary(t *testing.T) {
	seen := map[reflect.Type]bool{}
	var inspect func(reflect.Type)
	inspect = func(typ reflect.Type) {
		if seen[typ] {
			return
		}
		seen[typ] = true
		pkg := typ.PkgPath()
		if strings.HasPrefix(pkg, "github.com/terraform-zstack-modules/zsphere-sdk-go/") ||
			strings.HasPrefix(pkg, "github.com/zstackio/zstack-sdk-go-v2/") ||
			strings.Contains(pkg, "/internal/cloud/") || typ.Kind() == reflect.Interface ||
			typ.Implements(reflect.TypeFor[error]()) {
			t.Errorf("unsafe public API field type %s", typ)
			return
		}
		switch typ.Kind() {
		case reflect.Map:
			inspect(typ.Key())
			inspect(typ.Elem())
		case reflect.Slice, reflect.Array, reflect.Pointer:
			inspect(typ.Elem())
		case reflect.Struct:
			for field := range typ.Fields() {
				if field.IsExported() && field.Tag.Get("json") != "-" {
					inspect(field.Type)
				}
			}
		}
	}
	inspect(reflect.TypeFor[infrav1.ZStackCluster]())
	inspect(reflect.TypeFor[infrav1.ZStackMachine]())
	inspect(reflect.TypeFor[infrav1.ZStackMachineTemplate]())
}
