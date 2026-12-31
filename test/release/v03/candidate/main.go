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

// Command candidate recomputes the private archive and prints only the
// proposal digest. Approval is independent and arrives out of band.
package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	strict "sigs.k8s.io/json"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/release/v03/seal"
)

func main() {
	result, err := run(os.Args[1:])
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "CandidateNotVerified")
		os.Exit(1)
	}
	_, _ = fmt.Fprintln(os.Stdout, result)
}

func run(args []string) (string, error) {
	if len(args) != 4 {
		return "", seal.ErrInvalid
	}
	root, err := os.OpenRoot(args[1])
	if err != nil {
		return "", seal.ErrInvalid
	}
	defer func() { _ = root.Close() }()
	open := func(key string) (io.ReadCloser, error) {
		name := strings.TrimPrefix(key, "sha256:")
		st, err := root.Lstat(name)
		if err != nil || !st.Mode().IsRegular() {
			return nil, seal.ErrInvalid
		}
		return root.Open(name)
	}
	f, e := os.Open(args[2])
	if e != nil {
		return "", seal.ErrInvalid
	}
	defer func() { _ = f.Close() }()
	const max = 2 << 20
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || len(raw) > max {
		return "", seal.ErrInvalid
	}
	switch args[0] {
	case "freeze":
		var idx seal.Index
		extra, err := strict.UnmarshalStrict(raw, &idx)
		if err != nil || len(extra) > 0 {
			return "", seal.ErrInvalid
		}
		return seal.Freeze(args[3], idx, open)
	case "verify":
		if _, err := seal.Verify(raw, args[3], open); err == nil {
			return args[3], nil
		}
	}
	return "", seal.ErrInvalid
}
