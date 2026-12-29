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

package guestobserver

import (
	"os"
	"testing"
	"time"
)

func TestReplayFence(t *testing.T) {
	path := t.TempDir() + "/watermark"
	if err := os.WriteFile(path, make([]byte, 8), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if claim(f, now) != nil || claim(f, now) == nil || claim(f, now.Add(-time.Second)) == nil {
		t.Fatal("invalid order")
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	f, err = os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if claim(f, now) == nil || claim(f, now.Add(time.Second)) != nil {
		t.Fatal("restart order")
	}
}

func TestTrustedFiles(t *testing.T) {
	if _, err := read(bootPath); err != nil {
		t.Fatal("linux boot reader")
	}
	for _, path := range []string{"/proc/self/status", "/dev/null", "/tmp/file", "/etc"} {
		if _, err := read(path); err == nil {
			t.Fatal("unsafe path")
		}
	}
}
