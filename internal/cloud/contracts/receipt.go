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

import (
	"context"
	"errors"
	"regexp"
)

type Outcome uint8

const (
	Unknown Outcome = iota // Includes the zero receipt. Observe before any further write.
	Completed
	Accepted
	Rejected // Positive evidence that this submission did not execute.
)

// Reason is a closed diagnostic vocabulary. Never retain an SDK error, response
// body, Location header or credential in the result returned to the caller.
type Reason uint8

const (
	NoFailure Reason = iota
	InvalidRequest
	ScopeMismatch
	PermissionDenied
	PermissionUnknown
	CredentialExpired
	Unsupported
	Conflict
	RateLimited
	NotFound
	Timeout
	TransportFailure
	InvalidResponse
)

// Receipt is constructed only from normalized evidence. A missing receipt is
// deliberately indistinguishable from an unknown submission.
type Receipt struct {
	outcome Outcome
	taskID  string
	reason  Reason
}

func (r Receipt) Outcome() Outcome { return r.outcome }
func (r Receipt) TaskID() string   { return r.taskID }
func (r Receipt) Reason() Reason   { return r.reason }

// Only an extracted opaque job identifier may cross the adapter boundary.
var taskIDPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

// NewReceipt fails closed on contradictory or incomplete evidence. In particular,
// an HTTP error alone does not prove that a write never reached the backend.
func NewReceipt(outcome Outcome, taskID string, reason Reason) Receipt {
	if taskID != "" && !taskIDPattern.MatchString(taskID) {
		return Receipt{reason: InvalidResponse}
	}
	switch outcome {
	case Completed:
		if reason == NoFailure {
			return Receipt{outcome: Completed, taskID: taskID}
		}
	case Accepted:
		if taskID != "" && reason == NoFailure {
			return Receipt{outcome: Accepted, taskID: taskID}
		}
	case Rejected:
		switch reason {
		case InvalidRequest, ScopeMismatch, PermissionDenied, PermissionUnknown, CredentialExpired, Unsupported, Conflict, RateLimited:
			if taskID == "" {
				return Receipt{outcome: Rejected, reason: reason}
			}
		}
	case Unknown:
		if reason > NoFailure && reason <= InvalidResponse {
			return Receipt{taskID: taskID, reason: reason}
		}
	}
	return Receipt{reason: InvalidResponse}
}

// Unconfirmed handles failures without evidence of non-execution. A previously
// verified task ID can still be used for a read-only follow-up.
func Unconfirmed(taskID string, err error) Receipt {
	reason := TransportFailure
	switch {
	case err == nil:
		reason = InvalidResponse
	case errors.Is(err, context.DeadlineExceeded):
		reason = Timeout
	}
	return NewReceipt(Unknown, taskID, reason)
}
