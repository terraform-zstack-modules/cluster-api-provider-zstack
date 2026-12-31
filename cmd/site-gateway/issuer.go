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
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"
	strict "sigs.k8s.io/json"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/orchestrator/issuer"
)

// runIssuer never starts the TLS server or loads its keys or login Secrets.
func runIssuer(raw []byte) error {
	var cfg issuer.Config
	if extra, err := strict.UnmarshalStrict(raw, &cfg); err != nil || len(extra) > 0 ||
		os.Getenv("CAPZ_GATEWAY_CATALOG_ONLY") == "1" || len(os.Args) != 1 {
		return gateway.ErrDenied
	}
	rc, err := rest.InClusterConfig()
	scheme := runtime.NewScheme()
	if err != nil || core.AddToScheme(scheme) != nil || capi.AddToScheme(scheme) != nil ||
		infra.AddToScheme(scheme) != nil {
		return gateway.ErrDenied
	}
	rc.Timeout = 5 * time.Second
	api, err := client.New(rc, client.Options{Scheme: scheme})
	if err != nil {
		return gateway.ErrDenied
	}
	p := issuer.Publisher{Config: cfg, API: api}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		bounded, cancel := context.WithTimeout(ctx, 25*time.Second)
		if p.Publish(bounded) != nil {
			log.Print("GatewayPermitPublicationUnavailable")
		}
		cancel()
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}
