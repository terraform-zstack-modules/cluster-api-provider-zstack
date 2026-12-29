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
	"testing"
)

func TestReceiptEvidence(t *testing.T) {
	const jobID = "job-1"
	for _, tc := range []struct {
		name    string
		got     Receipt
		outcome Outcome
		taskID  string
		reason  Reason
	}{
		{"zero value", Receipt{}, Unknown, "", NoFailure},
		{"immediate", NewReceipt(Completed, "", NoFailure), Completed, "", NoFailure},
		{"submitted", NewReceipt(Accepted, jobID, NoFailure), Accepted, jobID, NoFailure},
		{"refused before execution", NewReceipt(Rejected, "", PermissionDenied), Rejected, "", PermissionDenied},
		{"lost response", Unconfirmed("", errors.New("disconnect")), Unknown, "", TransportFailure},
		{"poll timeout", Unconfirmed(jobID, context.DeadlineExceeded), Unknown, jobID, Timeout},
		{"missing response", Unconfirmed("", nil), Unknown, "", InvalidResponse},
		{"job no longer visible", NewReceipt(Unknown, jobID, NotFound), Unknown, jobID, NotFound},
		{"missing job ID", NewReceipt(Accepted, "", NoFailure), Unknown, "", InvalidResponse},
		{"untrusted location", NewReceipt(Accepted, "/api/jobs/1", NoFailure), Unknown, "", InvalidResponse},
		{"completion with error", NewReceipt(Completed, "", Conflict), Unknown, "", InvalidResponse},
		{"rejection after submission", NewReceipt(Rejected, jobID, Conflict), Unknown, "", InvalidResponse},
		{"missing job is not rejection", NewReceipt(Rejected, "", NotFound), Unknown, "", InvalidResponse},
		{"timeout is not rejection", NewReceipt(Rejected, "", Timeout), Unknown, "", InvalidResponse},
		{"invalid state", NewReceipt(255, "", NoFailure), Unknown, "", InvalidResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got.Outcome() != tc.outcome || tc.got.TaskID() != tc.taskID || tc.got.Reason() != tc.reason {
				t.Fatalf("unexpected receipt: %+v", tc.got)
			}
		})
	}
}
