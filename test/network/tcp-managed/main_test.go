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
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestSample(t *testing.T) {
	for _, tc := range []struct {
		seq          []bool
		ok, recovery bool
	}{
		{[]bool{true, false, false, true}, true, true},
		{[]bool{false, true}, false, false},
		{[]bool{true, false}, false, false},
		{[]bool{true, true}, true, false},
	} {
		var result bytes.Buffer
		clock := time.Unix(1, 0)
		i := 0
		ok := sample(&result, len(tc.seq), func() bool { i++; return tc.seq[i-1] },
			func() time.Time { return clock }, func() { clock = clock.Add(time.Second) })
		if ok != tc.ok || strings.Contains(result.String(), "observed_recovery_ms=2000") != tc.recovery {
			t.Fatal("ambiguous recovery result")
		}
	}
	var result bytes.Buffer
	if observe(strings.NewReader(`{"Key":"sensitive","Address":"127.0.0.1"}`), &result) || result.Len() != 0 {
		t.Fatal("unsafe observation accepted")
	}
}
