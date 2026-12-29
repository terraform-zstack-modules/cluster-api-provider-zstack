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
	"net/http"
	"testing"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/internal/cleanuptest"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

func TestCleanupChannel(t *testing.T) {
	f := newFixture()
	req := f.request()
	req.Operation.ID = taskID
	g := CleanupGrant{Account: accountID, ConnectionSecret: "login", TagUUID: otherID,
		Delivery: vm.Delivery{Create: req.Operation, NetworkID: networkID, ImageID: imageID,
			Version: vm.DeliveryVersion{SecretUID: "secret", ResourceVersion: "opaque", Channel: vm.UserData}}}
	cleanuptest.Run(t, g, marker(req.Operation.Binding),
		func(t *testing.T, handler http.HandlerFunc, controls CleanupControls) vm.CleanupChannel {
			fixture := newFixture()
			fixture.extra = handler
			pool, _ := fixture.connect(t)
			return NewCleanup(pool, controls)
		})
}
