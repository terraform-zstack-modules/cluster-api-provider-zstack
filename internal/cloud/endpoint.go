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

// Package cloud exposes the shared endpoint protocol without SDK dependencies.
package cloud

import "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/internal/frontend"

type Target = frontend.Target
type Member = frontend.Member
type Grant = frontend.Grant
type Plan = frontend.Plan
type Snapshot = frontend.Snapshot
type Change = frontend.Change
type Client = frontend.Client
type Controls = frontend.Controls
type Endpoint = frontend.Endpoint
type EndpointNetwork = frontend.Network
type EndpointIdentity = frontend.Identity
