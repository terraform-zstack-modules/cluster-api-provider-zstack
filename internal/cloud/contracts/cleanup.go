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

package contracts

import "regexp"

var cleanupVersion = regexp.MustCompile("^(0|[1-9][0-9]*)([.](0|[1-9][0-9]*)){2,3}$")

// CleanupCompatible rejects noncanonical versions and known residual guest
// channels. This check alone never authorizes maintenance or delivery.
func CleanupCompatible(platform Platform, version, method string) bool {
	if !cleanupVersion.MatchString(version) || (platform != Cloud && platform != ZSvirt) {
		return false
	}
	if method == "StopStart" {
		return true
	}
	if platform == Cloud && version == "5.5.22.430" || platform == ZSvirt && version == "1.2.0.62" {
		return false
	}
	return method == "Hot"
}
