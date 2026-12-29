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

package v1alpha1_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/cluster-api/util/contract"
	"sigs.k8s.io/yaml"

	infrav1 "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
)

// TestInfrastructureAPI checks the generated CRDs against both the Go scheme
// and CAPI's naming and version negotiation inputs without starting an API server.
func TestInfrastructureAPI(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := infrav1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	gv := schema.GroupVersion{Group: clusterv1.GroupVersionInfrastructure.Group, Version: "v1alpha1"}
	for _, kind := range []string{"ZStackCluster", "ZStackMachine", "ZStackMachineTemplate"} {
		t.Run(kind, func(t *testing.T) {
			for _, name := range []string{kind, kind + "List"} {
				if _, err := scheme.New(gv.WithKind(name)); err != nil {
					t.Fatal(err)
				}
			}
			name := contract.CalculateCRDName(gv.Group, kind)
			filename := gv.Group + "_" + strings.TrimSuffix(name, "."+gv.Group) + ".yaml"
			b, err := os.ReadFile(filepath.Join("..", "..", "config", "crd", "bases", filename))
			if err != nil {
				t.Fatal(err)
			}
			var crd apiextensionsv1.CustomResourceDefinition
			if err := yaml.Unmarshal(b, &crd); err != nil {
				t.Fatal(err)
			}
			s := crd.Spec
			if crd.Name != name || s.Group != gv.Group || s.Scope != apiextensionsv1.NamespaceScoped ||
				s.Names.Kind != kind || s.Names.ListKind != kind+"List" {
				t.Fatalf("unexpected CRD %s (group %s, scope %s, names %+v)", crd.Name, s.Group, s.Scope, s.Names)
			}
			if len(s.Versions) != 1 || s.Versions[0].Name != gv.Version || !s.Versions[0].Served || !s.Versions[0].Storage {
				t.Fatalf("expected %s as the single served and storage version", gv.Version)
			}
			if got := crd.Labels[clusterv1.GroupVersion.String()]; got != gv.Version {
				t.Errorf("contract %s maps to %q, want %q", clusterv1.GroupVersion, got, gv.Version)
			}
		})
	}
}
