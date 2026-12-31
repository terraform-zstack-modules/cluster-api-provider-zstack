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
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	strict "sigs.k8s.io/json"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
)

type config struct {
	Probe                              *probeConfig
	Platform                           gateway.Platform
	Listen, CallerSPKI, StateDirectory string
	ClientCA, Certificate, Key         string
}

func main() {
	if run() != nil {
		os.Exit(1)
	}
}

func configureGatewayAPI(rc *rest.Config, probe bool) {
	rc.Timeout = 4 * time.Second
	if !probe {
		// A single serialized dispatch needs multiple live policy and Secret
		// reads. Budget for those reads without caching or extending the loan.
		rc.QPS, rc.Burst = 20, 30
	}
}

func run() error {
	input := os.Stdin
	if os.Getenv("CAPZ_MOUNTED_CONFIG") == "1" {
		f, e := os.Open("/config/config.json")
		if e != nil {
			return gateway.ErrDenied
		}
		defer func() { _ = f.Close() }()
		input = f
	}
	raw, err := io.ReadAll(io.LimitReader(input, 1<<20+1))
	if err != nil || len(raw) > 1<<20 {
		return gateway.ErrDenied
	}
	defer clear(raw)
	if os.Getenv("CAPZ_GATEWAY_ISSUER_ONLY") == "1" {
		return runIssuer(raw)
	}
	var cfg config
	if unknown, e := strict.UnmarshalStrict(raw, &cfg); e != nil || len(unknown) > 0 {
		return gateway.ErrDenied
	}
	if cfg.Listen == "PodIP" {
		cfg.Listen = os.Getenv("CAPZ_GATEWAY_POD_IP") + ":8443"
	}
	addr, err := netip.ParseAddrPort(cfg.Listen)
	if cfg.Probe == nil && (err != nil || addr.Port() == 0 || !addr.Addr().IsPrivate() && !addr.Addr().IsLoopback()) {
		return gateway.ErrDenied
	}
	ca, err := os.ReadFile(cfg.ClientCA)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		return gateway.ErrDenied
	}
	pair, err := tls.LoadX509KeyPair(cfg.Certificate, cfg.Key)
	if err != nil {
		return gateway.ErrDenied
	}
	rc, err := rest.InClusterConfig()
	if err != nil {
		return gateway.ErrDenied
	}
	configureGatewayAPI(rc, cfg.Probe != nil)
	scheme := runtime.NewScheme()
	if core.AddToScheme(scheme) != nil {
		return gateway.ErrDenied
	}
	api, err := client.New(rc, client.Options{Scheme: scheme})
	if err != nil {
		return gateway.ErrDenied
	}
	if os.Getenv("CAPZ_GATEWAY_CATALOG_ONLY") == "1" {
		cfg.Platform.CatalogOnly = true
	}
	cfg.Platform.API = api
	if cfg.Probe != nil {
		return cfg.Probe.run(cfg.Platform, api, roots, pair)
	}
	if len(os.Args) != 1 {
		return gateway.ErrDenied
	}
	platform := cfg.Platform
	srv, err := gateway.OpenServer(platform.Site, cfg.CallerSPKI, cfg.StateDirectory, platform.Resolve, platform.Forward)
	if err != nil {
		return err
	}
	defer srv.Close()
	httpd := &http.Server{Addr: cfg.Listen, Handler: srv,
		TLSConfig: &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, MinVersion: tls.VersionTLS13,
			Certificates: []tls.Certificate{pair}, SessionTicketsDisabled: true},
		ErrorLog: log.New(io.Discard, "", 0), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 8 * time.Second,
		WriteTimeout: 70 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 8192}
	httpd.SetKeepAlivesEnabled(false)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	stopped := make(chan error, 1)
	go func() { stopped <- httpd.ListenAndServeTLS("", "") }()
	select {
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 70*time.Second)
		defer cancel()
		return httpd.Shutdown(shutdown)
	case e := <-stopped:
		if errors.Is(e, http.ErrServerClosed) {
			return nil
		}
		return gateway.ErrDenied
	}
}
