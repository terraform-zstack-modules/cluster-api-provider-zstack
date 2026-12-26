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

// Command access hands one verified kubeconfig to an anonymous Linux pipe.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	strict "sigs.k8s.io/json"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
)

func main() {
	signal.Ignore(syscall.SIGPIPE)
	if run(os.Args[1:], os.Stdout) != nil {
		fmt.Fprintln(os.Stderr, delivery.ErrAccessDenied)
		os.Exit(1)
	}
}

func read(path string, out any, protected bool) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || (protected && info.Mode().Perm()&0222 != 0) {
		return false
	}
	data, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil || len(data) > 1<<20 {
		return false
	}
	issues, err := strict.UnmarshalStrict(data, out)
	return err == nil && len(issues) == 0
}

func pipe(f *os.File) bool {
	info, err := f.Stat()
	if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		return false
	}
	dest, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", f.Fd()))
	return err == nil && strings.HasPrefix(dest, "pipe:[")
}

func openLog(path string) (*os.File, error) {
	log, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, delivery.ErrAccessDenied
	}
	info, err := log.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		_ = log.Close()
		return nil, delivery.ErrAccessDenied
	}
	return log, nil
}

func run(args []string, out *os.File) error {
	flags := flag.NewFlagSet("access", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	target := flags.String("target", "", "protected management target JSON")
	ca := flags.String("ca", "", "management CA file")
	token := flags.String("token-file", "", "short-lived management token file")
	proof := flags.String("workload-ca", "", "independently verified workload cluster CA PEM")
	grant := flags.String("grant", "", "read-only access grant JSON")
	request := flags.String("request", "", "workload access request JSON")
	audit := flags.String("audit", "", "pre-created private audit log")
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		return delivery.ErrAccessDenied
	}
	log, err := openLog(*audit)
	if err != nil {
		return delivery.ErrAccessDenied
	}
	defer func() { _ = log.Close() }()
	b := delivery.AccessBroker{Audit: func(e delivery.AccessEvent) error {
		if json.NewEncoder(log).Encode(e) != nil {
			return delivery.ErrAccessDenied
		}
		return log.Sync()
	}, Grant: func() (delivery.AccessGrant, error) {
		var g delivery.AccessGrant
		if !read(*grant, &g, true) {
			return g, delivery.ErrAccessDenied
		}
		return g, nil
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	var r delivery.AccessRequest
	if read(*request, &r, false) && pipe(out) && read(*target, &b.Management, false) {
		if b.CA, err = os.ReadFile(*proof); err == nil {
			b.API, _ = b.Management.Connect(ctx, *ca, *token)
		}
	}
	return b.Download(ctx, r, out)
}
