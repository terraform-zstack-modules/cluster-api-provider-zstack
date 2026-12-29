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
	"crypto/sha256"
	"fmt"
	"sync"

	"k8s.io/apimachinery/pkg/types"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
)

type cleanupKey struct{}
type loan struct {
	mu     sync.Mutex
	digest string
	mixed  bool
}

// CleanupReceipt correlates this condition with one protected observation.
// Never publish a raw audit identifier, boot identifier or platform object.
func CleanupReceipt(machine, node types.UID, audit string) string {
	if machine == "" || node == "" || audit == "" {
		return ""
	}
	return fmt.Sprintf("Receipt sha256:%x", sha256.Sum256(fmt.Appendf(nil, "%q", []string{string(machine), string(node), audit})))
}

// TrackCleanup scopes a receipt to one reconciliation. A successful
// verifier alone cannot publish it; the VM cleanup service must agree.
func TrackCleanup(ctx context.Context, uid types.UID, verify registration.ConfirmCleanup) (context.Context, registration.ConfirmCleanup) {
	if verify == nil {
		return ctx, nil
	}
	l := &loan{}
	return context.WithValue(ctx, cleanupKey{}, l), func(ctx context.Context, p registration.CleanupFiles) bool {
		if p.Guest.Ref.MachineInfrastructureUID != uid || !verify(ctx, p) {
			return false
		}
		value := CleanupReceipt(uid, p.Guest.NodeUID, p.Guest.AuditID)
		l.mu.Lock()
		defer l.mu.Unlock()
		if value == "" || l.digest != "" && l.digest != value {
			l.mixed = true
		}
		l.digest = value
		return !l.mixed
	}
}
func cleanupDigest(ctx context.Context) string {
	l, ok := ctx.Value(cleanupKey{}).(*loan)
	if !ok {
		return ""
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.mixed {
		return ""
	}
	return l.digest
}
