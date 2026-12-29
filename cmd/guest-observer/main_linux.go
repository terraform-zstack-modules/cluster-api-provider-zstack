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

package main

import (
	"context"
	"os"
	"time"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/guestobserver"
)

func main() {
	// Include stalled stdin and stdout in the time budget.
	deadline := time.AfterFunc(8*time.Second, func() { os.Exit(1) })
	if len(os.Args) != 1 || guestobserver.Run(context.Background(), os.Stdin, os.Stdout) != nil {
		os.Exit(1)
	}
	deadline.Stop()
}
