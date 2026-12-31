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
	"os"
	"testing"
)

func TestRefuseOverridesAndUnapprovedStart(t *testing.T) {
	const timeoutFlag = "-timeout"
	for _, args := range [][]string{
		{"-platform", "cloud"}, {"-role", "Native"}, {timeoutFlag, "0s"}, {timeoutFlag, "1m", "cloud"},
	} {
		if execute(args) != 2 {
			t.Fatal("platform override or invalid options accepted")
		}
	}
	a, x := t.TempDir(), t.TempDir()
	if execute([]string{"-archive", a, "-exchange", x, timeoutFlag, "1s", "-count", "0"}) != 1 {
		t.Fatal("accepted missing reader or authority")
	}
	for _, dir := range []string{a, x} {
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Fatal("unapproved attempt touched station state")
		}
	}
}
