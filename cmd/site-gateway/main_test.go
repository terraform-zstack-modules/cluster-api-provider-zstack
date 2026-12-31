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
	"testing"
	"time"

	"k8s.io/client-go/rest"
)

func TestGatewayAPILimits(t *testing.T) {
	for _, tc := range []struct {
		name  string
		probe bool
		qps   float32
		burst int
	}{
		{"gateway", false, 20, 30},
		{"probe", true, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc := &rest.Config{}
			configureGatewayAPI(rc, tc.probe)
			if rc.Timeout != 4*time.Second || rc.QPS != tc.qps || rc.Burst != tc.burst || rc.RateLimiter != nil {
				t.Fatalf("timeout=%v qps=%v burst=%d", rc.Timeout, rc.QPS, rc.Burst)
			}
		})
	}
}
