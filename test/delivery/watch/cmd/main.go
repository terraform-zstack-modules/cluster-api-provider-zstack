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

// Command status performs one direct, read-only management observation.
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
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func read(path string, out any) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	issues, err := strict.UnmarshalStrict(b, out)
	return err == nil && len(issues) == 0
}

func run() error {
	target := flag.String("target", "", "protected management target JSON")
	ca := flag.String("ca", "", "management CA file")
	token := flag.String("token-file", "", "short-lived management service account token file")
	access := flag.String("access", "", "protected status grant JSON")
	path := flag.String("registration-file", "", "absolute protected provider registration file")
	ledger := flag.String("probe-log", "", "protected JSON array of all attempts including failures")
	events := flag.String("actions", "", "optional protected JSON array of action timestamps")
	reportOnly := flag.Bool("report-only", false, "emit only a current probe-eligible workload report")
	flag.Parse()
	var endpoint delivery.ManagementTarget
	var grant delivery.ViewGrant
	if !read(*target, &endpoint) || !read(*access, &grant) || *path == "" {
		return errors.New("InvalidObservationInput")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	api, err := endpoint.Connect(ctx, *ca, *token)
	if err != nil {
		return err
	}
	status, err := delivery.ReadStatus(ctx, api, grant, *path, func() ([]cluster.ProbeEvidence, error) {
		var rounds []cluster.ProbeEvidence
		if *ledger != "" && !read(*ledger, &rounds) {
			return nil, delivery.ErrObservation
		}
		return rounds, nil
	})
	if err != nil {
		return err
	}
	if *reportOnly {
		if !status.Report.CanProbe() || time.Since(status.Report.ObservedAt) > time.Minute {
			return errors.New("WorkloadNotProbeEligible")
		}
		if json.NewEncoder(os.Stdout).Encode(status.Report) != nil {
			return errors.New("ReportOutputFailed")
		}
		return nil
	}
	var observations []delivery.ActionEvent
	if *events != "" && !read(*events, &observations) {
		return errors.New("InvalidActionLog")
	}
	latency, err := delivery.Summarize(status.ClusterUID, observations)
	if err != nil {
		return err
	}
	output := struct {
		delivery.Status
		Latency delivery.Latency
	}{status, latency}
	if json.NewEncoder(os.Stdout).Encode(output) != nil {
		return errors.New("OutputFailed")
	}
	return nil
}
