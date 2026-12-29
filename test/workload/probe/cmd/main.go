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

// Command probe runs a single authorized network acceptance round.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/workload/probe"
)

func main() {
	if !run() {
		fmt.Fprintln(os.Stderr, "network probe unavailable, failed or unconfirmed")
		os.Exit(1)
	}
}

func run() bool {
	target := flag.String("target", "", "protected target JSON")
	report := flag.String("report", "", "fresh workload report JSON")
	roots := flag.String("ca", "", "approved CA PEM")
	key := flag.String("token-file", "", "short-lived probe runner token")
	apply := flag.Bool("apply", false, "create probes and verify cleanup")
	flag.Parse()
	if !*apply {
		return false
	}
	var t probe.Target
	var r cluster.WorkloadReport
	if !read(*target, &t) || !read(*report, &r) {
		return false
	}
	ca, err := os.ReadFile(*roots)
	if err != nil {
		return false
	}
	token, err := os.ReadFile(*key)
	if err != nil {
		return false
	}
	defer clear(token)
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer cancel()
	e, err := probe.Run(ctx, t, ca, string(token), r)
	if err != nil || json.NewEncoder(os.Stdout).Encode(e) != nil {
		return false
	}
	return e.Cleaned && (e.Result == cluster.ProbePassed || e.Result == cluster.ProbeDegraded)
}

func read(path string, out any) bool {
	b, err := os.ReadFile(path)
	return err == nil && json.Unmarshal(b, out) == nil
}
