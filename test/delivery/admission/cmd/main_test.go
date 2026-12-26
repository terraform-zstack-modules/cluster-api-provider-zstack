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
	"path/filepath"
	"strings"
	"testing"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
)

func TestCommandStrict(t *testing.T) {
	path := filepath.Join(t.TempDir(), "request")
	for raw, want := range map[string]string{
		`{"workers":{"replicas":1.5}}`:       "workers.replicas",
		`{"workers":{"replicas":"private"}}`: "workers.replicas",
		`{"name":"demo","name":"other"}`:     "InvalidRequestJSON",
		`{"private":"spoofed"}`:              "InvalidRequestJSON",
		`{"name":"demo"}`:                    "",
	} {
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		err := parseRequest(path, &delivery.Request{})
		if (err == nil) != (want == "") ||
			err != nil && (!strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "private")) {
			t.Fatalf("expected %s, got %v", want, err)
		}
	}
}
