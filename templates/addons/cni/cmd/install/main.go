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

// Command install renders the bundle by default and writes only with -apply.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/templates/addons/cni"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	target := flag.String("target", "", "approved workload target JSON")
	inventory := flag.String("runtime-lock", "", "verified node runtime inventory")
	ca := flag.String("ca", "", "workload cluster CA PEM file")
	token := flag.String("token-file", "", "short-lived installer token file")
	grants := flag.Bool("grants", false, "render only the platform RBAC prerequisite")
	apply := flag.Bool("apply", false, "create missing objects on the specified workload cluster")
	flag.Parse()
	var t cni.Target
	data, err := os.ReadFile(*target)
	if err != nil || json.Unmarshal(data, &t) != nil {
		return errors.New("invalid target file")
	}
	lock, err := os.ReadFile(*inventory)
	if err != nil {
		return cni.ErrMaterials
	}
	if *apply && *grants {
		return errors.New("grants are render-only")
	}
	if !*apply {
		objects, err := cni.Render(t, lock)
		if err != nil {
			return err
		}
		if *grants {
			objects = cni.Grants(objects)
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"apiVersion": "v1", "kind": "List", "items": objects})
	}
	roots, err := os.ReadFile(*ca)
	if err != nil {
		return cni.ErrIdentity
	}
	credential, err := os.ReadFile(*token)
	if err != nil {
		return cni.ErrIdentity
	}
	defer clear(credential)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	count, err := cni.Install(ctx, t, lock, roots, string(credential))
	if err != nil {
		return err
	}
	fmt.Printf("CNI objects created: %d\n", count)
	return nil
}
