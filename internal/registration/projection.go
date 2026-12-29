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

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	strict "sigs.k8s.io/json"
)

var ErrProjection = errors.New("RegistrationProjectionRejected")

const CAPZLogs = "CAPZ"

// Projection uses the reader's exact v2 schema. A protected publisher tracks
// its own prior digest separately; a matching cluster name is never ownership.
type Projection grant
type ProjectionShape = shape
type LogProof = logIsolation

func stamp(g grant) string {
	b, _ := json.Marshal(g)
	return fmt.Sprintf("sha256:%x", sha256.Sum256(b))
}

// MergeProjection applies one owned insertion, renewal or removal. Other
// entries, including expired manual ones, retain their order and meaning.
func MergeProjection(data []byte, uid, prior string, next *Projection) ([]byte, string, error) {
	var d document
	if extra, err := strict.UnmarshalStrict(data, &d); err != nil || len(extra) != 0 || d.Version != 2 || d.Grants == nil || uid == "" {
		return nil, "", ErrProjection
	}
	pos := -1
	for i, g := range d.Grants {
		if !g.valid(2) || slices.ContainsFunc(d.Grants[:i], g.conflicts) {
			return nil, "", ErrProjection
		}
		if g.ClusterUID == uid {
			if g.Evidence.LogScope != CAPZLogs || prior != stamp(g) {
				return nil, "", ErrProjection
			}
			pos = i
		}
	}
	if (pos < 0) != (prior == "") {
		return nil, "", ErrProjection
	}
	var revision string
	if next == nil {
		if pos < 0 {
			return nil, "", ErrProjection
		}
		d.Grants = slices.Delete(d.Grants, pos, pos+1)
	} else {
		g := grant(*next)
		if uid != g.ClusterUID || g.Evidence.LogScope != CAPZLogs || !g.logsVerified(time.Now()) || g.ValidUntil.After(g.Evidence.LogIsolation.ValidUntil) {
			return nil, "", ErrProjection
		}
		if pos < 0 {
			d.Grants = append(d.Grants, g)
		} else {
			old := d.Grants[pos]
			if old.Evidence.RequestUID != g.Evidence.RequestUID || old.InfrastructureUID != g.InfrastructureUID ||
				old.pin() != g.pin() || old.scope() != g.scope() || old.ClusterName != g.ClusterName {
				return nil, "", ErrProjection
			}
			d.Grants[pos] = g
		}
		if _, err := d.lookup(uid); err != nil {
			return nil, "", ErrProjection
		}
		revision = stamp(g)
	}
	b, err := json.Marshal(d)
	if err != nil || len(b) > maxBytes {
		return nil, "", ErrProjection
	}
	return b, revision, nil
}
