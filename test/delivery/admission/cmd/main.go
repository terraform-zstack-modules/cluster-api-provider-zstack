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

// Command submit creates a protected request on the management API.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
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
	return len(issues) == 0 && err == nil
}

func run() error {
	management := flag.String("target", "", "protected management target JSON")
	approval := flag.String("approvals", "", "protected preflight evidence JSON")
	request := flag.String("request", "", "cluster request JSON")
	template := flag.String("template", "", "released template YAML")
	receipt := flag.String("receipt", "", "stable private receipt file")
	ca := flag.String("ca", "", "approved management CA PEM")
	token := flag.String("token-file", "", "short-lived management token")
	apply := flag.Bool("apply", false, "create missing objects")
	flag.Parse()
	var t delivery.ManagementTarget
	var r delivery.Request
	var a delivery.Approvals
	if !*apply || *receipt == "" || !read(*management, &t) {
		return errors.New("ApplyTargetAndReceiptRequired")
	}
	if err := parseRequest(*request, &r); err != nil {
		return err
	}
	if !read(*approval, &a) {
		return errors.New("InvalidApprovalsJSON")
	}
	data, err := os.ReadFile(*template)
	if err != nil {
		return errors.New("InvalidTemplateFile")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	api, err := t.Connect(ctx, *ca, *token)
	if err != nil {
		return err
	}
	result, err := delivery.Submit(ctx, api, r, a, data, *receipt)
	if err != nil {
		if reason, ok := errors.AsType[*delivery.FieldError](err); ok {
			return reason
		}
		return errors.New("SubmissionFailed")
	}
	if json.NewEncoder(os.Stdout).Encode(result) != nil {
		return errors.New("ReceiptOutputFailed")
	}
	return nil
}

// Report only known typed fields. Strict decoder messages and unknown keys
// can contain user-supplied values and must not be forwarded.
func parseRequest(path string, r *delivery.Request) error {
	data, err := os.ReadFile(path)
	if err == nil {
		if mismatch, ok := errors.AsType[*json.UnmarshalTypeError](json.Unmarshal(data, r)); ok && mismatch.Field != "" {
			return &delivery.FieldError{Field: mismatch.Field, Reason: "InvalidType"}
		}
		var checked delivery.Request
		if issues, err := strict.UnmarshalStrict(data, &checked); err == nil && len(issues) == 0 {
			*r = checked
			return nil
		}
	}
	return errors.New("InvalidRequestJSON")
}
