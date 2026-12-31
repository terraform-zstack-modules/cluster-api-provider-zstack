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

// Package wire defines the only messages exchanged with the guest. No
// infrastructure identity, approval, script, content or digest is sent.
package wire

import (
	"errors"
	"regexp"
	"time"

	strict "sigs.k8s.io/json"
)

const (
	Version  = "capz.guest/v1"
	MaxAge   = 2 * time.Minute
	MaxBytes = 1024

	Pending  = "Pending"
	Consumed = "Consumed"
	Failed   = "Failed"
	Expired  = "Expired"

	Present = "Present"
	Absent  = "Absent"
	Unknown = "Unknown"
)

var (
	nonce      = regexp.MustCompile("^[a-f0-9]{64}$")
	boot       = regexp.MustCompile("^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")
	ErrInvalid = errors.New("GuestMessageInvalid")
	ErrTime    = errors.New("GuestClockOrExpiry")
)

type Challenge struct {
	Version    string    `json:"version"`
	Nonce      string    `json:"nonce"`
	IssuedAt   time.Time `json:"issuedAt"`
	ValidUntil time.Time `json:"validUntil"`
}

type Response struct {
	Version         string    `json:"version"`
	Nonce           string    `json:"nonce"`
	BootID          string    `json:"bootID"`
	ObservedAt      time.Time `json:"observedAt"`
	Outcome         string    `json:"outcome"`
	OriginalChannel string    `json:"originalChannel"`
}

func ValidBoot(id string) bool {
	return boot.MatchString(id) && id != "00000000-0000-0000-0000-000000000000"
}

func decode(data []byte, out any) bool {
	if len(data) > MaxBytes {
		return false
	}
	violations, err := strict.UnmarshalStrict(data, out)
	return err == nil && len(violations) == 0
}

func ParseChallenge(data []byte, now time.Time) (Challenge, error) {
	var c Challenge
	if !decode(data, &c) || c.Version != Version || !nonce.MatchString(c.Nonce) {
		return Challenge{}, ErrInvalid
	}
	if c.IssuedAt.IsZero() || c.IssuedAt.After(now) || !now.Before(c.ValidUntil) || c.ValidUntil.Sub(c.IssuedAt) > MaxAge {
		return Challenge{}, ErrTime
	}
	return c, nil
}

func ParseResponse(data []byte) (Response, error) {
	var r Response
	if !decode(data, &r) || r.Version != Version || !nonce.MatchString(r.Nonce) || !ValidBoot(r.BootID) || r.ObservedAt.IsZero() {
		return Response{}, ErrInvalid
	}
	switch r.Outcome {
	case Pending, Consumed, Failed, Expired:
	default:
		return Response{}, ErrInvalid
	}
	switch r.OriginalChannel {
	case Present, Absent, Unknown:
	default:
		return Response{}, ErrInvalid
	}
	return r, nil
}
