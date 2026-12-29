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

package cni

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"

	authorization "k8s.io/api/authorization/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

var (
	ErrGrants   = errors.New("CNIPreinstalledRBACRequired")
	errAbsent   = errors.New("ObjectNotFound")
	ErrConflict = errors.New("CNIObjectConflict")
)

// Install is a create-only transaction with a read barrier. On any failed or
// ambiguous call, stop. A later invocation starts by inspecting every object.
func Install(ctx context.Context, t Target, runtimeLock, ca []byte, token string) (int, error) {
	objects, err := Render(t, runtimeLock)
	if err != nil {
		return 0, err
	}
	w, err := connect(t, ca, token)
	if err != nil {
		return 0, err
	}
	defer w.client.CloseIdleConnections()
	if err = w.checkTarget(ctx, t); err != nil {
		return 0, err
	}
	missing := make([]unstructured.Unstructured, 0, len(objects))
	checked := map[authorization.ResourceAttributes]bool{}
	for _, obj := range objects {
		var live unstructured.Unstructured
		err = w.call(ctx, collection(obj)+"/"+obj.GetName(), nil, &live)
		if errors.Is(err, errAbsent) {
			if isGrant(obj) {
				return 0, fmt.Errorf("%w: %s/%s", ErrGrants, obj.GetKind(), obj.GetName())
			}
			attr := authorization.ResourceAttributes{
				Group: obj.GroupVersionKind().Group, Namespace: obj.GetNamespace(), Resource: resource(obj), Verb: "create",
			}
			if !checked[attr] {
				ok, reviewErr := w.allowed(ctx, attr)
				if reviewErr != nil {
					return 0, reviewErr
				}
				if !ok {
					return 0, fmt.Errorf("%w: create %s", ErrPermission, attr.Resource)
				}
				checked[attr] = true
			}
			missing = append(missing, obj)
			continue
		}
		if err != nil {
			return 0, err
		}
		if !matches(obj, live) {
			return 0, conflict(obj)
		}
	}
	for n, obj := range missing {
		var created unstructured.Unstructured
		if err = w.call(ctx, collection(obj), &obj, &created); err != nil {
			return n, fmt.Errorf("%w: %s/%s", err, obj.GetKind(), obj.GetName())
		}
		if !matches(obj, created) {
			return n + 1, conflict(obj)
		}
	}
	return len(missing), nil
}

func conflict(obj unstructured.Unstructured) error {
	return fmt.Errorf("%w: %s/%s", ErrConflict, obj.GetKind(), obj.GetName())
}

// The pinned manifest contains only built-in resources with regular plurals.
// Avoid discovery, list or broad read permissions during bootstrap.
func resource(obj unstructured.Unstructured) string { return strings.ToLower(obj.GetKind()) + "s" }

func collection(obj unstructured.Unstructured) string {
	prefix := "/apis/" + obj.GetAPIVersion()
	if obj.GroupVersionKind().Group == "" {
		prefix = "/api/v1"
	}
	if ns := obj.GetNamespace(); ns != "" {
		prefix += "/namespaces/" + ns
	}
	return prefix + "/" + resource(obj)
}

func isGrant(obj unstructured.Unstructured) bool {
	return obj.GroupVersionKind().Group == "rbac.authorization.k8s.io"
}

// Grants selects the exact RBAC objects for trusted platform preparation.
// The installer cannot create, change or bind these roles.
func Grants(objects []unstructured.Unstructured) []unstructured.Unstructured {
	grants := make([]unstructured.Unstructured, 0, 8)
	for _, obj := range objects {
		if isGrant(obj) {
			grants = append(grants, obj)
		}
	}
	return grants
}

func matches(want, got unstructured.Unstructured) bool {
	if got.GetDeletionTimestamp() != nil || got.GetUID() == "" || !contains(want.Object, got.Object) {
		return false
	}
	if want.GetKind() == "ConfigMap" && !reflect.DeepEqual(want.Object["data"], got.Object["data"]) {
		return false
	}
	return true
}

// The apiserver adds metadata, status and defaulted fields. Compare every
// declared field and exact arrays, including container order and RBAC rules.
func contains(want, got any) bool {
	switch x := want.(type) {
	case map[string]any:
		y, ok := got.(map[string]any)
		if !ok {
			return false
		}
		for k, v := range x {
			value, present := y[k]
			// VolumeMount.readOnly=false is omitted on API round trips.
			if !present && k == "readOnly" && v == false {
				continue
			}
			if !present || !contains(v, value) {
				return false
			}
		}
		return true
	case []any:
		y, ok := got.([]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for i := range x {
			if !contains(x[i], y[i]) {
				return false
			}
		}
		return true
	default:
		return reflect.DeepEqual(want, got)
	}
}
