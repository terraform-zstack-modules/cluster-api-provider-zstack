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

package zstack

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

func TestRecycleInventory(t *testing.T) {
	for name, change := range map[string]struct {
		from, to string
		want     c.InstanceState
	}{
		"owned":              {"", "", c.Present},
		"recycled":           {"Running", "Destroyed", c.InRecycleBin},
		"missing share flag": {`"isShareable":false`, `"unknown":false`, 0},
		"shared":             {`"isShareable":false`, `"isShareable":true`, 0},
		"extra disk":         {`}]}`, `},{"type":"Data"}]}`, 0},
		"protected":          {`"type":"Root"`, `"type":"Root","protected":true`, 0},
		"retained":           {`"type":"Root"`, `"type":"Root","retain":true`, 0},
		"wrong VM":           {`"vmInstanceUuid":"` + machineID, `"vmInstanceUuid":"` + otherID, 0},
		"other account":      {"", "", 0},
		"foreign tag":        {"", "", 0},
	} {
		t.Run(name, func(t *testing.T) {
			h := newRetirement(t)
			status := "Ready"
			if change.want == c.InRecycleBin {
				status = "Deleted"
			}
			raw := fmt.Sprintf(`{"uuid":%q,"state":"Running","rootVolumeUuid":%q,"allVolumes":[{"uuid":%q,"type":"Root","status":%q,"state":"Enabled","rootImageUuid":%q,"isShareable":false,"vmInstanceUuid":%q}]}`, machineID, otherID, otherID, status, imageID, machineID)
			if change.from != "" {
				raw = strings.Replace(raw, change.from, change.to, 1)
			}
			h.extra = func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Error("unexpected write")
					return
				}
				switch {
				case r.URL.Path == api+vmPath:
					if r.URL.Query().Get("q") != "uuid="+machineID {
						t.Error("unscoped inventory")
					}
					_, _ = fmt.Fprintf(w, `{"inventories":[%s]}`, raw)
				case r.URL.Query().Get("q") == "resourceUuid="+otherID:
					switch r.URL.Path {
					case api + "accounts/resources/refs":
						account := accountID
						if name == "other account" {
							account = taskID
						}
						_, _ = fmt.Fprintf(w, `{"inventories":[{"resourceUuid":%q,"resourceType":"VolumeVO","accountUuid":%q}]}`, otherID, account)
					case api + "user-tags":
						tags := "[]"
						if name == "foreign tag" {
							tags = `[{"tag":"retain"}]`
						}
						_, _ = fmt.Fprintf(w, `{"inventories":%s}`, tags)
					default:
						t.Error("unexpected disk query")
					}
				default:
					h.backend(t, w, r)
				}
			}
			if err := h.run(t, func(ctx context.Context, compute c.Compute) {
				target, reason := compute.(c.Recycler).InspectRetirement(ctx, h.op.Binding)
				if change.want == 0 {
					if reason == c.NoFailure || target != (c.RecycleTarget{}) {
						t.Fatal("unsafe recycle inventory accepted")
					}
				} else if reason != c.NoFailure || target.Binding != h.op.Binding || target.State != change.want || target.ImageID != imageID || target.RootVolumeUUID != otherID {
					t.Fatalf("inventory mismatch, reason %d", reason)
				}
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
