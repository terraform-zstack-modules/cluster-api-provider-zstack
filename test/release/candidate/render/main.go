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

// Command render validates the approved variable map before template expansion.
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/templates/endpoint/cloud"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/templates/endpoint/zsvirt"
)

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: capz-render cloud|zsvirt cluster-template.yaml variables.json")
		os.Exit(2)
	}
	template, err := os.ReadFile(os.Args[2])
	data, readErr := os.ReadFile(os.Args[3])
	var vars map[string]string
	if err != nil || readErr != nil || json.Unmarshal(data, &vars) != nil || len(template) == 0 {
		fmt.Fprintln(os.Stderr, "cannot read template or variable map")
		os.Exit(1)
	}
	render := cloud.Render
	switch os.Args[1] {
	case "cloud":
	case "zsvirt":
		render = zsvirt.Render
	default:
		fmt.Fprintln(os.Stderr, "unknown platform")
		os.Exit(2)
	}
	output, err := render(template, vars)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if _, err := os.Stdout.Write(output); err != nil {
		os.Exit(1)
	}
}
