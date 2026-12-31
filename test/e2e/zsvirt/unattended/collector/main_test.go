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

func TestNoCollectionFromForeignOrUnpinnedSource(t *testing.T) {
	const timeoutFlag = "-timeout"
	if execute([]string{"-platform", "cloud", timeoutFlag, "2s"}) != 2 {
		t.Fatal("foreign platform allowed")
	}
	if execute([]string{"-native", timeoutFlag, "2s"}) != 2 {
		t.Fatal("accepted native fallback")
	}
	dir := t.TempDir()
	if execute([]string{"-archive", dir, "-vault", dir, timeoutFlag, "2s"}) != 1 {
		t.Fatal("missing source or isolation accepted")
	}
	if names, err := os.ReadDir(dir); err != nil || len(names) > 0 {
		t.Fatal("recorded an unauthorized attempt")
	}
}
