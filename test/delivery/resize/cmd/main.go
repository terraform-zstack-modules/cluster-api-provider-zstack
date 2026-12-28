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

// Command resize observes a single pool or submits one conditional scale update.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	strict "sigs.k8s.io/json"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/delivery"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func read(path string, out any) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	issues, err := strict.UnmarshalStrict(data, out)
	return err == nil && len(issues) == 0
}

func run() error {
	target := flag.String("target", "", "protected management target JSON")
	ca := flag.String("ca", "", "management CA file")
	token := flag.String("token-file", "", "short-lived service account token file")
	grant := flag.String("grant", "", "protected pool authorization JSON")
	request := flag.String("request", "", "resize request JSON (requires -apply)")
	apply := flag.Bool("apply", false, "conditionally update the approved worker pool")
	flag.Parse()
	var endpoint delivery.ManagementTarget
	var access delivery.ResizeGrant
	var req delivery.ResizeRequest
	if flag.NArg() != 0 || *apply != (*request != "") || !read(*target, &endpoint) ||
		!read(*grant, &access) || *apply && !read(*request, &req) {
		return errors.New("InvalidResizeInput")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	api, err := endpoint.Connect(ctx, *ca, *token)
	if err != nil {
		return err
	}
	var status delivery.PoolStatus
	if *apply {
		status, err = delivery.ResizePool(ctx, api, access, req)
	} else {
		status, err = delivery.ReadPool(ctx, api, access)
	}
	if err != nil {
		return err
	}
	if json.NewEncoder(os.Stdout).Encode(status) != nil {
		return errors.New("OutputFailed")
	}
	return nil
}
