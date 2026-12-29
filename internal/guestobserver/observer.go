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

// Package guestobserver implements the read-only guest side of capz.guest/v1.
package guestobserver

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	strict "sigs.k8s.io/json"

	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/attestation/wire"
)

const (
	bootPath  = "/proc/sys/kernel/random/boot_id"
	cloudPath = "/run/cloud-init/instance-data.json"
	original  = "/var/lib/capz-guest/original"
	consumed  = "/var/lib/capz-guest/consumed"
	current   = "/run/capz-guest/current"
)

var (
	errUnavailable = errors.New("ObservationUnavailable")
	uuid           = regexp.MustCompile("^[0-9a-f]{32}$")
)

type observer struct {
	read      func(string) ([]byte, error)
	claim     func(time.Time) error
	transport http.RoundTripper
	now       func() time.Time
}

type source struct {
	id, firstBoot, boot, outcome string
}

// Pin the original delivery profile. Unrelated cloud-init fields (which can
// include arbitrary strings) never enter a response or diagnostic.
func (o observer) identity() (source, error) {
	b, err := o.read(bootPath)
	boot := strings.TrimSuffix(string(b), "\n")
	if err != nil || !wire.ValidBoot(boot) {
		return source{}, errUnavailable
	}
	raw, err := o.read(cloudPath)
	var instance struct {
		V1 struct {
			ID          string `json:"instance_id"`
			Cloud       string `json:"cloud_name"`
			Platform    string `json:"platform"`
			Subplatform string `json:"subplatform"`
		} `json:"v1"`
		DS      json.RawMessage `json:"ds"`
		Keys    []string        `json:"sensitive_keys"`
		Receipt json.RawMessage `json:"capz_ec2_v1"`
	}
	violations, decodeErr := strict.UnmarshalStrict(raw, &instance, strict.DisallowDuplicateFields)
	if err != nil || decodeErr != nil || len(violations) > 0 {
		return source{}, errUnavailable
	}
	v := instance.V1
	if v.Cloud != "zstack" || v.Platform != "ec2" || v.Subplatform != "metadata ("+address+")" ||
		!uuid.MatchString(v.ID) || strings.Trim(v.ID, "0") == "" {
		return source{}, errUnavailable
	}
	// A redacted ds is only usable with a receipt from the image's Ec2
	// plugin. Never rescue malformed or conflicting plaintext with a receipt.
	marked := 0
	for _, key := range instance.Keys {
		if key == "ds" {
			marked++
		}
	}
	suffix := "\n"
	if string(instance.DS) == `"redacted for non-root user"` {
		if marked != 1 || string(instance.Receipt) != `"`+api+" "+v.ID+" "+boot+`"` {
			return source{}, errUnavailable
		}
		suffix = " capz_ec2_v1\n"
	} else {
		var ds struct {
			API  string `json:"_metadata_api_version"`
			Meta struct {
				ID string `json:"instance-id"`
			} `json:"meta-data"`
		}
		violations, decodeErr := strict.UnmarshalStrict(instance.DS, &ds, strict.DisallowDuplicateFields)
		if marked != 0 || instance.Receipt != nil || decodeErr != nil || len(violations) > 0 || ds.API != api || ds.Meta.ID != v.ID {
			return source{}, errUnavailable
		}
	}
	pin, err := o.read(original)
	first := strings.TrimSuffix(strings.TrimPrefix(string(pin), v.ID+" "), suffix)
	if err != nil || !wire.ValidBoot(first) || string(pin) != v.ID+" "+first+suffix {
		return source{}, errUnavailable
	}
	s := source{id: v.ID, firstBoot: first, boot: boot, outcome: wire.Pending}
	// A historical receipt alone cannot establish consumption on this boot.
	// Require this boot's successful cloud-final hook and the immutable origin.
	proof, proofErr := o.read(consumed)
	live, liveErr := o.read(current)
	if proofErr == nil && liveErr == nil && string(proof) == string(pin) && string(live) == v.ID+" "+boot+suffix {
		s.outcome = wire.Consumed
	}
	return s, nil
}

func (o observer) observe(ctx context.Context, data []byte) (wire.Response, error) {
	start := o.now()
	ch, err := wire.ParseChallenge(data, start)
	if err != nil {
		return wire.Response{}, err
	}
	if o.claim(ch.IssuedAt) != nil {
		return wire.Response{}, errUnavailable
	}
	s, err := o.identity()
	if err != nil {
		return wire.Response{}, errUnavailable
	}
	bounded, cancel := context.WithTimeout(ctx, min(5*time.Second, ch.ValidUntil.Sub(start)))
	defer cancel()
	state := sample(bounded, o.transport, s.id)
	after, err := o.identity()
	now := o.now()
	if err != nil || after != s || now.Before(start) || !now.Before(ch.ValidUntil) || ctx.Err() != nil {
		return wire.Response{}, errUnavailable
	}
	if bounded.Err() != nil || state == wire.Absent && s.outcome != wire.Consumed {
		state = wire.Unknown
	}
	return wire.Response{Version: wire.Version, Nonce: ch.Nonce, BootID: s.boot, ObservedAt: now.UTC(), Outcome: s.outcome, OriginalChannel: state}, nil
}
