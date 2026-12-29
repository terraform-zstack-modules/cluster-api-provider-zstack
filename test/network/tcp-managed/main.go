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

// Command tcp-managed observes an existing frontend from one management
// or node network using only the original workload API identity.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/netip"
	"os"
	"time"

	strict "sigs.k8s.io/json"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/zstack"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/zsvirt"
)

type observation struct {
	Platform               c.Platform
	Address, CA, Cert, Key string
	Samples                int
}

func main() {
	if !observe(os.Stdin, os.Stdout) {
		os.Exit(1)
	}
}

func observe(in io.Reader, out io.Writer) bool {
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(in, limit+1))
	if err != nil || len(data) > limit {
		return false
	}
	var cfg observation
	if unknown, decodeErr := strict.UnmarshalStrict(data, &cfg); decodeErr != nil || len(unknown) > 0 {
		return false
	}
	ip, err := netip.ParseAddr(cfg.Address)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || cfg.Samples < 2 || cfg.Samples > 600 {
		return false
	}
	roots := x509.NewCertPool()
	pair, err := tls.X509KeyPair([]byte(cfg.Cert), []byte(cfg.Key))
	if err != nil || !roots.AppendCertsFromPEM([]byte(cfg.CA)) {
		return false
	}
	health := zstack.HTTPSHealth
	switch cfg.Platform {
	case c.Cloud:
	case c.ZSvirt:
		health = zsvirt.HTTPSHealth
	default:
		return false
	}
	target := cloud.Target{Address: cfg.Address, Port: 6443}
	probe := health(roots, pair)
	return sample(out, cfg.Samples,
		func() bool { return probe(context.Background(), target, target.Address) == c.NoFailure },
		time.Now, func() { time.Sleep(time.Second) })
}

// Report individual samples and the conservative observed recovery intervals.
// No observed failure is not proof of continuous availability.
func sample(out io.Writer, count int, probe func() bool, now func() time.Time, pause func()) bool {
	start := now()
	var failure time.Time
	for n := range count {
		at := now()
		ok := probe()
		end := now()
		if _, err := fmt.Fprintf(out, "sample=%d start_ms=%d end_ms=%d ready=%t\n",
			n, at.Sub(start).Milliseconds(), end.Sub(start).Milliseconds(), ok); err != nil {
			return false
		}
		if n == 0 && !ok {
			return false
		}
		if !ok && failure.IsZero() {
			failure = at
		}
		if ok && !failure.IsZero() {
			if _, err := fmt.Fprintf(out, "observed_recovery_ms=%d\n", end.Sub(failure).Milliseconds()); err != nil {
				return false
			}
			failure = time.Time{}
		}
		if n+1 < count {
			pause()
		}
	}
	return failure.IsZero()
}
