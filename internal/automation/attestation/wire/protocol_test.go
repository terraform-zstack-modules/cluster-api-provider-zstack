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

package wire

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestResponseVocabulary(t *testing.T) {
	r := Response{
		Version: Version, Nonce: strings.Repeat("e", 64), BootID: "21c9d09c-9976-4a62-9a92-b8c4030b9d05",
		ObservedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
	}
	for _, outcome := range []string{Pending, Consumed, Failed, Expired, "OK"} {
		for _, state := range []string{Present, Absent, Unknown, "Denied"} {
			r.Outcome, r.OriginalChannel = outcome, state
			raw, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			got, err := ParseResponse(raw)
			if outcome == "OK" || state == "Denied" {
				if err != ErrInvalid || got != (Response{}) {
					t.Fatal("invalid outcome or channel accepted")
				}
			} else if err != nil || got != r {
				t.Fatal("round trip failed")
			}
		}
	}
}

func TestOnlyV1Challenge(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	base := Challenge{Version: Version, Nonce: strings.Repeat("d", 64), IssuedAt: now, ValidUntil: now.Add(MaxAge)}
	for _, change := range []func(*Challenge){
		func(c *Challenge) { c.Version = "capz.guest/v2" },
		func(c *Challenge) { c.Nonce = strings.ToUpper(c.Nonce) },
		func(c *Challenge) { c.Nonce = c.Nonce[:63] },
		func(c *Challenge) { c.IssuedAt = time.Time{} },
	} {
		c := base
		change(&c)
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := ParseChallenge(raw, now); err == nil || got != (Challenge{}) {
			t.Fatal("unsafe challenge accepted")
		}
	}
}
