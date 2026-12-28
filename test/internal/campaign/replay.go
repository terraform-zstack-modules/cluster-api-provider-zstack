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

package campaign

import (
	"slices"
	"strings"
)

func (f files) verified(tests map[string]string, key, pkg, test string, paths ...string) bool {
	rows := []string{pkg, test, "pass"}
	slices.Sort(paths)
	for _, name := range paths {
		if len(f[name]) == 0 {
			return false
		}
		rows = append(rows, name+"="+sha(f[name]))
	}
	return tests[key] == sha([]byte(strings.Join(rows, "\n")))
}
func (f files) specialties(tests map[string]string) bool {
	for _, key := range []string{"submission", cancelKey} {
		name := "TestSubmissionEvidence"
		if key == cancelKey {
			name = "TestCancelEvidence"
		}
		if !f.verified(tests, key, "e2e/faults", name, indexFile, edgeFile(cloud), edgeFile(virt),
			key+".target.json", key+".evidence.json") {
			return false
		}
	}
	return f.verified(tests, "security", "e2e/security", "TestSecurityEvidence", "security.target.json", "security.evidence.json") &&
		f.verified(tests, "fleet", "e2e/capacity", "TestFleetEvidence", "fleet/cloud.target.json", "fleet/cloud.evidence.json",
			"fleet/zsvirt.target.json", "fleet/zsvirt.evidence.json")
}
