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

package gateway

import (
	"context"
	"time"

	"k8s.io/apimachinery/pkg/util/wait"
)

type PendingReader interface {
	Pending(context.Context, Site) ([]Ref, error)
}

// WaitForIdle observes the entire site, including other processes. It
// neither revokes outstanding grants nor replaces a fresh policy check.
func WaitForIdle(ctx context.Context, reader PendingReader, site Site) bool {
	if reader == nil || ctx.Err() != nil {
		return false
	}
	err := wait.PollUntilContextTimeout(ctx, 100*time.Millisecond, 3*time.Second, true,
		func(bounded context.Context) (bool, error) {
			rows, err := reader.Pending(bounded, site)
			return err == nil && bounded.Err() == nil && len(rows) == 0, err
		})
	return err == nil && ctx.Err() == nil
}
