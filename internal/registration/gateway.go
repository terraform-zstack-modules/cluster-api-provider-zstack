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

package registration

import c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"

// GatewayAPIs returns a fresh copy of the v2 minimum live permission checks.
func GatewayAPIs(platform c.Platform) map[c.Permission][]string {
	if platform != c.Cloud && platform != c.ZSvirt {
		return nil
	}
	return (grant{Platform: platform}).apis()
}
