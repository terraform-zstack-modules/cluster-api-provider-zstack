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
	_ "embed"
	"errors"
	"io"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/yaml"
)

//go:embed installer-rbac.yaml
var installerRBAC string

// InstallerPermissions returns fresh copies, in creation order. The privileged
// preparer never accepts caller-supplied objects or permission rules.
func InstallerPermissions() ([]unstructured.Unstructured, error) {
	if digest([]byte(installerRBAC)) != "9cc278a368821e56ca0f1856cae62327d4fd33579b16afa3d4e9ee3ec074c0a7" {
		return nil, ErrMaterials
	}
	d := yaml.NewYAMLOrJSONDecoder(strings.NewReader(installerRBAC), 4096)
	byKind := map[string]unstructured.Unstructured{}
	for {
		var obj unstructured.Unstructured
		err := d.Decode(&obj)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || obj.GetName() != Account {
			return nil, ErrMaterials
		}
		byKind[obj.GetKind()] = obj
	}
	var objects []unstructured.Unstructured
	for _, kind := range []string{"ServiceAccount", "Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"} {
		obj, ok := byKind[kind]
		if !ok {
			return nil, ErrMaterials
		}
		objects = append(objects, obj)
	}
	return objects, nil
}

// Matches applies the same drift check during privileged readback and installation.
func Matches(want, live unstructured.Unstructured) bool { return matches(want, live) }

// Collection returns the REST path for an object from Render or InstallerPermissions.
func Collection(obj unstructured.Unstructured) string { return collection(obj) }
