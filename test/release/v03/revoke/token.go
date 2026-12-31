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

// Command revoke is an independent site process. It only handles the single
// initial kubeadm bootstrap Secret of a new, exclusively delegated cluster.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

const (
	system     = meta.NamespaceSystem
	secrets    = "/api/v1/namespaces/kube-system/secrets"
	onlyTokens = "?fieldSelector=type%3Dbootstrap.kubernetes.io%2Ftoken"
	metadata   = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1"
)

var (
	errDenied = errors.New("InitialTokenRetirementBlocked")
	pattern   = regexp.MustCompile("^bootstrap-token-[a-z0-9]{6}$")
)

type token struct {
	UID                 types.UID
	Version, NameDigest string
}

func sum(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

// No generic Secret client, content fallback, arbitrary selector or
// redirect. A non-metadata response cannot enter the object decoder.
func inventory(ctx context.Context, h *http.Client, origin string) ([]meta.PartialObjectMetadata, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(origin, "/")+secrets+onlyTokens, nil)
	if err != nil {
		return nil, errDenied
	}
	req.Header.Set("Accept", metadata)
	resp, err := h.Do(req)
	if err != nil {
		return nil, errDenied
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, errDenied
	}
	var result struct {
		meta.TypeMeta
		Metadata meta.ListMeta   `json:"metadata"`
		Items    json.RawMessage `json:"items"`
	}
	dec := json.NewDecoder(io.LimitReader(resp.Body, 1<<20))
	dec.DisallowUnknownFields()
	if dec.Decode(&result) != nil || dec.Decode(new(any)) != io.EOF || result.Kind != "PartialObjectMetadataList" ||
		result.APIVersion != "meta.k8s.io/v1" || result.Metadata.ResourceVersion == "" || result.Metadata.Continue != "" ||
		result.Items == nil {
		return nil, errDenied
	}
	var items []meta.PartialObjectMetadata
	fields := json.NewDecoder(bytes.NewReader(result.Items))
	fields.DisallowUnknownFields()
	if fields.Decode(&items) != nil {
		return nil, errDenied
	}
	return items, nil
}

func identify(v meta.PartialObjectMetadata, born, control time.Time) (token, error) {
	t := v.CreationTimestamp.Time
	if v.Namespace != system || !pattern.MatchString(v.Name) || v.UID == "" || v.ResourceVersion == "" ||
		v.DeletionTimestamp != nil || len(v.Finalizers) != 0 || len(v.OwnerReferences) != 0 || len(v.ManagedFields) != 1 ||
		len(v.Annotations) != 0 || len(v.Labels) != 0 || t.Before(born) || t.After(born.Add(5*time.Minute)) ||
		t.After(control.Add(time.Minute)) || t.After(time.Now()) {
		return token{}, errDenied
	}
	m := v.ManagedFields[0]
	if m.Manager != "kubeadm" || m.Operation != meta.ManagedFieldsOperationUpdate || m.APIVersion != "v1" ||
		m.Time == nil || !m.Time.Time.Equal(t) || m.FieldsV1 == nil || m.FieldsType != "FieldsV1" {
		return token{}, errDenied
	}
	var fields map[string]map[string]json.RawMessage
	if json.Unmarshal(m.FieldsV1.GetRawBytes(), &fields) != nil {
		return token{}, errDenied
	}
	for _, key := range []string{"f:token-id", "f:token-secret", "f:usage-bootstrap-authentication",
		"f:usage-bootstrap-signing", "f:expiration"} {
		if _, ok := fields["f:data"][key]; !ok {
			return token{}, errDenied
		}
	}
	return token{UID: v.UID, Version: v.ResourceVersion, NameDigest: sum([]byte(v.Name))}, nil
}

func remove(ctx context.Context, h *http.Client, origin, name string, t token) error {
	if !pattern.MatchString(name) || sum([]byte(name)) != t.NameDigest || t.UID == "" || t.Version == "" {
		return errDenied
	}
	body, err := json.Marshal(meta.DeleteOptions{Preconditions: &meta.Preconditions{UID: &t.UID,
		ResourceVersion: &t.Version}})
	if err != nil {
		return errDenied
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete,
		strings.TrimRight(origin, "/")+secrets+"/"+name, bytes.NewReader(body))
	if err != nil {
		return errDenied
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1")
	resp, err := h.Do(req)
	if err != nil {
		return errDenied
	}
	// Do not decode a deletion response. Only a later inventory can prove absence.
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errDenied
	}
	return nil
}
