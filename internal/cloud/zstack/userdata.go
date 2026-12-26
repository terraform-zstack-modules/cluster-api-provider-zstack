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
	"crypto/sha256"
	"encoding/base64"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

const (
	userDataPrefix   = "userdata::"
	redactedDelivery = "[redacted]"
)

// The input is CABPK's decoded Secret.data["value"], not a Kubernetes JSON
// representation. Preserve byte order, padding, line endings and final newline.
func userDataTag(data c.Bootstrap) string {
	raw := data.Bytes()
	defer clear(raw)
	return userDataPrefix + base64.StdEncoding.EncodeToString(raw)
}

// GuestDelivery is independent test evidence collected from an isolated
// instance, never from a user-supplied annotation, tag, IP or hostname.
// Only compare an inert probe, never export a hash of a real join ticket.
type GuestDelivery struct {
	Binding                                 c.Binding         `json:"-"`
	NetworkID, ImageID                      string            `json:"-"`
	CloudID, InstanceID, RenderedInstanceID string            `json:"-"`
	Bytes                                   int               `json:"-"`
	Digest                                  [sha256.Size]byte `json:"-"`
	Isolated                                bool              `json:"-"`
}

func (GuestDelivery) String() string   { return redactedDelivery }
func (GuestDelivery) GoString() string { return redactedDelivery }

type DeliveryFailure string

const (
	MissingEvidence   DeliveryFailure = "DeliveryEvidenceMissing"
	UntrustedIdentity DeliveryFailure = "InstanceIdentityUntrusted"
	TruncatedData     DeliveryFailure = "UserDataTruncated"
	ChangedData       DeliveryFailure = "UserDataMismatch"
)

// DeliveryProof is valid only for the combination under test. It is not
// proof of successful kubeadm join, a NodeRef, or cleanup of a cloud copy.
type DeliveryProof struct {
	scope              c.Scope
	networkID, imageID string
	size               int
}

func (DeliveryProof) String() string   { return redactedDelivery }
func (DeliveryProof) GoString() string { return redactedDelivery }

// Covers bounds the raw payload size by the independently verified probe.
// Registration must also validate the release, import and negative tests.
func (p DeliveryProof) Covers(scope c.Scope, networkID, imageID string, size int) bool {
	return size > 0 && size <= p.size && p.scope == scope && p.networkID == networkID && p.imageID == imageID
}

// VerifyUserData compares the original probe against an authenticated
// per-instance capture and a fresh exact LookupVM result. Failure returns
// no usable evidence. Callers retain only the reason and original intent.
func VerifyUserData(req c.CreateRequest, instances []c.Instance, guest GuestDelivery) (DeliveryProof, DeliveryFailure) {
	b := req.Operation.Binding
	if b.Scope.Platform != c.Cloud || req.Operation.Check(b.Scope, c.Create) != c.NoFailure || !validBinding(b) ||
		!uuid.MatchString(req.ImageID) || !uuid.MatchString(req.NetworkID) || !guest.Isolated || guest.Digest == ([sha256.Size]byte{}) || guest.Bytes < 0 {
		return DeliveryProof{}, MissingEvidence
	}
	if len(instances) != 1 || !instances[0].Protected || instances[0].State != c.Present || instances[0].Binding != b ||
		guest.Binding != b || guest.NetworkID != req.NetworkID || guest.ImageID != req.ImageID ||
		guest.CloudID != "zstack" || guest.InstanceID != b.VMUUID || guest.RenderedInstanceID != b.VMUUID {
		return DeliveryProof{}, UntrustedIdentity
	}
	raw := req.Bootstrap.Bytes()
	defer clear(raw)
	if len(raw) == 0 {
		return DeliveryProof{}, MissingEvidence
	}
	if guest.Bytes < len(raw) {
		return DeliveryProof{}, TruncatedData
	}
	if guest.Bytes != len(raw) || guest.Digest != sha256.Sum256(raw) {
		return DeliveryProof{}, ChangedData
	}
	return DeliveryProof{scope: b.Scope, networkID: req.NetworkID, imageID: req.ImageID, size: len(raw)}, ""
}
