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

package site

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"
)

// RunCLI fixes the platform in the executable, independent of caller inputs.
func RunCLI(platform string, args []string) int {
	options := flag.NewFlagSet("unattended", flag.ContinueOnError)
	var c Command
	var timeout time.Duration
	c.Platform = platform
	options.StringVar(&c.Archive, "archive", "", "private replay directory")
	options.StringVar(&c.Exchange, "exchange", "", "independent recorder exchange")
	options.StringVar(&c.Reader, "reader", "", "trusted reader binary")
	options.StringVar(&c.ReaderDigest, "reader-digest", "", "approved reader SHA-256")
	options.StringVar(&c.Candidate, "candidate", "", "approved candidate SHA-256")
	options.StringVar(&c.Previous.Plan, "plan", "", "approved plan SHA-256")
	options.StringVar(&c.Previous.Head, "head", "", "external head")
	options.IntVar(&c.Previous.Count, "count", -1, "external attempt count")
	options.DurationVar(&timeout, "timeout", 0, "deadline within authorization")
	if options.Parse(args) != nil || timeout <= 0 || options.NArg() != 0 {
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	report, err := c.Run(ctx)
	cancel()
	if err != nil {
		fmt.Fprintln(os.Stderr, "CampaignNotAccepted")
		return 1
	}
	fmt.Printf("streak=%d samples=%d p95=%v maximum=%v\n", report.Streak, report.Samples, report.P95, report.Maximum)
	return 0
}

// CollectCLI runs separately from the requester using independent pins.
func CollectCLI(platform string, args []string) int {
	var c Collector
	c.Platform = platform
	options := flag.NewFlagSet("collector", flag.ContinueOnError)
	options.StringVar(&c.Archive, "archive", "", "private replay directory")
	options.StringVar(&c.Exchange, "exchange", "", "recorder exchange")
	options.StringVar(&c.Vault, "vault", "", "authoritative private evidence directory")
	options.StringVar(&c.Source, "source", "", "independent source directory")
	options.StringVar(&c.Launcher, "launcher", "", "approved cold start program")
	options.StringVar(&c.LauncherDigest, "launcher-digest", "", "approved launcher SHA-256")
	options.StringVar(&c.RehearsalIdentity, "rehearsal-identity", "", "rehearsal Identity UID")
	options.StringVar(&c.RehearsalPolicy, "rehearsal-policy", "", "rehearsal Policy UID")
	options.StringVar(&c.Candidate, "candidate", "", "approved candidate SHA-256")
	options.StringVar(&c.Previous.Plan, "plan", "", "approved plan SHA-256")
	options.StringVar(&c.Previous.Head, "head", "", "external head")
	options.IntVar(&c.Previous.Count, "count", -1, "external attempt count")
	timeout := options.Duration("timeout", 0, "deadline within authorization")
	if options.Parse(args) != nil || *timeout <= 0 || options.NArg() != 0 {
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	_, err := c.Run(ctx)
	cancel()
	if err != nil {
		fmt.Fprintln(os.Stderr, "CollectionNotAccepted")
		return 1
	}
	return 0
}
