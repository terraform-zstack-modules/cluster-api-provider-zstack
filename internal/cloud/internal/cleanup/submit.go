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

package cleanup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
)

// Submit only acknowledges dispatch. The platform-supplied URL is never
// followed. Confirmation requires independent reads on a later reconcile.
func Submit(ctx context.Context, client *http.Client, endpoint, session, tag, create string) error {
	if session == "" || !id.MatchString(tag) || !id.MatchString(create) {
		return errDenied
	}
	digest := sha256.Sum256([]byte("capz:remove-userdata:" + create + ":" + tag))
	job := hex.EncodeToString(digest[:16])
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete,
		endpoint+"/zstack/v1/tags/"+tag+"?deleteMode=Permissive", nil)
	if err != nil {
		return errDenied
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "OAuth "+session)
	req.Header.Set("X-Session-Id", session)
	req.Header.Set("X-Job-UUID", job)
	resp, err := client.Do(req)
	if err != nil {
		return errUncertain
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNoContent {
		return nil
	}
	var result struct {
		Location string
		Error    json.RawMessage
		Success  *bool
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if err != nil || len(data) > 4096 || json.Unmarshal(data, &result) != nil ||
		len(result.Error) > 0 || (result.Success != nil && !*result.Success) {
		return errUncertain
	}
	if resp.StatusCode == http.StatusOK && result.Location == "" && bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) {
		return nil
	}
	u, err := url.Parse(result.Location)
	if resp.StatusCode != http.StatusAccepted || err != nil || u.Path != "/zstack/v1/api-jobs/"+job ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errUncertain
	}
	return nil
}
