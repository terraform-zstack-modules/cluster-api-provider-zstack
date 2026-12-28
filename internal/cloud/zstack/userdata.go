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

package zstack

import (
	"encoding/base64"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/internal/userdata"
)

const (
	userDataPrefix = "userdata::"
)

// The input is CABPK's decoded Secret.data["value"], not a Kubernetes JSON
// representation. Preserve byte order, padding, line endings and final newline.
func userDataTag(data c.Bootstrap) string {
	raw := data.Bytes()
	defer clear(raw)
	return userDataPrefix + base64.StdEncoding.EncodeToString(raw)
}

type GuestDelivery = userdata.GuestDelivery
type DeliveryFailure = userdata.DeliveryFailure
type DeliveryProof = userdata.DeliveryProof

const (
	MissingEvidence   = userdata.MissingEvidence
	UntrustedIdentity = userdata.UntrustedIdentity
	TruncatedData     = userdata.TruncatedData
	ChangedData       = userdata.ChangedData
)

// VerifyUserData only accepts evidence from this adapter's platform.
func VerifyUserData(req c.CreateRequest, instances []c.Instance, guest GuestDelivery) (DeliveryProof, DeliveryFailure) {
	return userdata.VerifyUserData(c.Cloud, req, instances, guest)
}
