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

// Command matrix emits the two verified rows together or a fixed failure code.
package main

import (
	"encoding/json"
	"io"
	"os"
	"regexp"
	"strings"

	strict "sigs.k8s.io/json"

	u "github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/unattended"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/unattended/site"
	matrix "github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/release/unattended-matrix"
)

var digest = regexp.MustCompile("^sha256:[0-9a-f]{64}$")

type pins struct {
	Approved      string
	Cloud, ZSvirt site.Input
}

func record(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	const limit = 2 << 20
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > limit {
		return nil, u.ErrEvidence
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, u.ErrEvidence
	}
	defer func() { _ = f.Close() }()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) || actual.Mode().Perm()&0077 != 0 {
		return nil, u.ErrEvidence
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) > limit {
		return nil, u.ErrEvidence
	}
	return data, nil
}

func run(args []string, output io.Writer) error {
	if len(args) != 3 {
		return u.ErrEvidence
	}
	b, err := record(args[0])
	if err != nil {
		return err
	}
	var p pins
	if unknown, e := strict.UnmarshalStrict(b, &p); e != nil || len(unknown) > 0 || !digest.MatchString(p.Approved) {
		return u.ErrEvidence
	}
	raw, err := record(args[1])
	if err != nil {
		return err
	}
	info, err := os.Lstat(args[2])
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return u.ErrEvidence
	}
	root, err := os.OpenRoot(args[2])
	if err != nil {
		return u.ErrEvidence
	}
	defer func() { _ = root.Close() }()
	current, err := root.Stat(".")
	if err != nil || !os.SameFile(info, current) || current.Mode().Perm()&0077 != 0 {
		return u.ErrEvidence
	}
	open := func(key string) (io.ReadCloser, error) {
		if !digest.MatchString(key) {
			return nil, u.ErrEvidence
		}
		name := strings.TrimPrefix(key, "sha256:")
		before, e := root.Lstat(name)
		if e != nil || !before.Mode().IsRegular() || before.Mode().Perm()&0077 != 0 {
			return nil, u.ErrEvidence
		}
		f, e := root.Open(name)
		if e != nil {
			return nil, u.ErrEvidence
		}
		after, e := f.Stat()
		if e != nil || !os.SameFile(before, after) || after.Mode().Perm()&0077 != 0 {
			_ = f.Close()
			return nil, u.ErrEvidence
		}
		return f, nil
	}
	rows, err := matrix.Verify(raw, p.Approved, open, p.Cloud, p.ZSvirt)
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(rows)
}

func main() {
	if run(os.Args[1:], os.Stdout) != nil {
		_, _ = os.Stderr.WriteString("MatrixNotVerified\n")
		os.Exit(1)
	}
}
