//go:build capz_unattended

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

package unattended

import (
	"testing"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/test/internal/unattended/site"
)

func TestZSvirtReplay(t *testing.T) {
	report, err := site.RunSite("zsvirt")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("ZSvirt normal attempts=%d streak=%d samples=%d p95=%s maximum=%s",
		len(report.Rounds), report.Streak, report.Samples, report.P95, report.Maximum)
}
