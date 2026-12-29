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
package webhook

import (
	"encoding/json"
	"os"
	"testing"
)

func TestReplicaPreflight(t *testing.T) {
	type row struct {
		ID            string
		Set           map[string]json.RawMessage
		Result, Field string
	}
	var base struct {
		Request struct {
			ControlPlane, Workers struct{ Replicas int32 }
		}
		Context struct{ AvailableWorkerSlots int32 }
	}
	var cases struct {
		Preflight []row
		Resize    struct{ Cases []row }
	}
	load := func(file string, dst any) {
		t.Helper()
		data, err := os.ReadFile("../../test/fixtures/admission/" + file)
		if err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(data, dst); err != nil {
			t.Fatal(err)
		}
	}
	load("cloud.json", &base)
	load("cases.json", &cases)
	for _, tc := range append(cases.Preflight, cases.Resize.Cases...) {
		const cp = "controlPlane.replicas"
		const pool = "workers.replicas"
		if tc.ID != "valid" && tc.Set[cp] == nil && tc.Set[pool] == nil {
			continue
		}
		t.Run(tc.ID, func(t *testing.T) {
			controlPlane, workers := base.Request.ControlPlane.Replicas, base.Request.Workers.Replicas
			for key, target := range map[string]*int32{cp: &controlPlane, pool: &workers} {
				if raw, ok := tc.Set[key]; ok {
					if err := json.Unmarshal(raw, target); err != nil {
						t.Fatal(err)
					}
				}
			}
			errs := ValidateReplicas(controlPlane, workers, base.Context.AvailableWorkerSlots)
			if tc.Result == "Accept" {
				if len(errs) != 0 {
					t.Fatal(errs)
				}
				return
			}
			if len(errs) != 1 || errs[0].Field != tc.Field || errs[0].Detail != tc.Result {
				t.Fatalf("expected %s at %s, got %v", tc.Result, tc.Field, errs)
			}
		})
	}
}
