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

package controller

import (
	"context"
	"strings"
	"testing"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
)

func TestCleanupReceipt(t *testing.T) {
	var pair registration.CleanupFiles
	pair.Guest.Ref.MachineInfrastructureUID = "infra"
	pair.Guest.NodeUID = "node"
	pair.Guest.AuditID = "never-report-a-raw-id"
	ctx, confirm := TrackCleanup(t.Context(), "infra", func(context.Context, registration.CleanupFiles) bool { return true })
	if cleanupDigest(ctx) != "" || !confirm(ctx, pair) || !confirm(ctx, pair) {
		t.Fatal("missing confirmation")
	}
	got := cleanupDigest(ctx)
	if got == "" || strings.Contains(got, pair.Guest.AuditID) || got != CleanupReceipt("infra", "node", pair.Guest.AuditID) || got == CleanupReceipt("foreign-receipt", "node", pair.Guest.AuditID) {
		t.Fatal("incorrect binding")
	}
	pair.Guest.AuditID = "foreign-receipt"
	if confirm(ctx, pair) || cleanupDigest(ctx) != "" || cleanupDigest(t.Context()) != "" {
		t.Fatal("mixed observations")
	}
}
