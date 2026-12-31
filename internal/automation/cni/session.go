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

package cni

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	auth "k8s.io/api/authentication/v1"
	coord "k8s.io/api/coordination/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	bundle "github.com/terraform-zstack-modules/cluster-api-provider-zstack/templates/addons/cni"
)

const (
	leaseCollection = "/apis/coordination.k8s.io/v1/namespaces/" + bundle.Namespace + "/leases"
	leasePath       = leaseCollection + "/" + bundle.Account
	annotation      = "infrastructure.cluster.x-k8s.io/cni-"
	pending         = annotation + "pending"
	binding         = annotation + "session"
	target          = annotation + "target"
	leaseSeconds    = int32(300)
	tokenSeconds    = int64(600)
)

var (
	ErrCleanup = errors.New("CNICleanupPending")
	ErrBusy    = errors.New("CNIInstallationInProgress")
)

// Receipt must be supplied by a protected API audit, never inferred from
// the current object. It can resolve only a single pending POST.
type Receipt struct {
	LeaseUID types.UID
	Kind     string
	UID      types.UID
}

// A single Lease journals only transient objects. The eight runtime grants
// never appear here. Its UID separates retries from a replacement session.
type session struct {
	*api
	lease  coord.Lease
	grants []object
}

func (c *api) validate(lease *coord.Lease) error {
	if lease.UID == "" || lease.ResourceVersion == "" || lease.DeletionTimestamp != nil ||
		lease.Name != bundle.Account || lease.Namespace != bundle.Namespace || lease.CreationTimestamp.IsZero() ||
		lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != string(c.plan.ClusterUID) ||
		lease.Spec.LeaseDurationSeconds == nil || *lease.Spec.LeaseDurationSeconds != leaseSeconds ||
		lease.Annotations[target] != c.plan.Target.SystemUID {
		return bundle.ErrConflict
	}
	return nil
}

func (c *api) acquire(ctx context.Context, grants []object) (*session, error) {
	holder, duration := string(c.plan.ClusterUID), leaseSeconds
	request := coord.Lease{
		TypeMeta: meta.TypeMeta{APIVersion: "coordination.k8s.io/v1", Kind: "Lease"},
		ObjectMeta: meta.ObjectMeta{Namespace: bundle.Namespace, Name: bundle.Account,
			Annotations: map[string]string{target: c.plan.Target.SystemUID}},
		Spec: coord.LeaseSpec{HolderIdentity: &holder, LeaseDurationSeconds: &duration},
	}
	s := &session{api: c, grants: grants}
	if err := c.call(ctx, http.MethodPost, leaseCollection, request, &s.lease); err != nil {
		return nil, err
	}
	if err := c.validate(&s.lease); err != nil {
		return nil, err
	}
	return s, nil
}

func (c *api) recover(ctx context.Context, grants []object, force bool, receipt *Receipt) error {
	s := &session{api: c, grants: grants}
	err := c.call(ctx, http.MethodGet, leasePath, nil, &s.lease)
	if errors.Is(err, errAbsent) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := c.validate(&s.lease); err != nil {
		return err
	}
	if !force && time.Now().Before(s.lease.CreationTimestamp.Add(time.Duration(leaseSeconds)*time.Second)) {
		return ErrBusy
	}
	if receipt != nil {
		if receipt.LeaseUID != s.lease.UID || receipt.Kind == "" || receipt.Kind != s.lease.Annotations[pending] || receipt.UID == "" {
			return ErrCleanup
		}
		s.lease.Annotations[annotation+"uid-"+strings.ToLower(receipt.Kind)] = string(receipt.UID)
	}
	return s.revoke(ctx)
}

func claim(o object) string { return annotation + "uid-" + strings.ToLower(o.GetKind()) }

func (s *session) mark(o *object) {
	o.SetAnnotations(map[string]string{target: s.plan.Target.SystemUID, binding: string(s.lease.UID)})
}

// Journal intent before POST. A lost response for an existing object
// requires an independently attested UID, even if all annotations match.
func (s *session) record(ctx context.Context, kind string) error {
	s.lease.Annotations[pending] = kind
	var updated coord.Lease
	if err := s.call(ctx, http.MethodPut, leasePath, &s.lease, &updated); err != nil {
		return err
	}
	if s.validate(&updated) != nil || updated.UID != s.lease.UID {
		return bundle.ErrConflict
	}
	for key, value := range s.lease.Annotations {
		if updated.Annotations[key] != value {
			return bundle.ErrConflict
		}
	}
	s.lease = updated
	return nil
}

func (s *session) authorize(ctx context.Context) (string, error) {
	for i, want := range s.grants {
		if strings.HasSuffix(want.GetKind(), "Binding") {
			if err := s.verify(ctx, s.grants[:i]); err != nil {
				return "", err
			}
		}
		s.mark(&want)
		if err := s.record(ctx, want.GetKind()); err != nil {
			return "", err
		}
		var live object
		if err := s.call(ctx, http.MethodPost, bundle.Collection(want), &want, &live); err != nil {
			return "", err
		}
		// Admission may have changed the declaration. Retain a verified
		// creation UID so a rejected grant can still be revoked immediately.
		if live.GroupVersionKind() == want.GroupVersionKind() && live.GetName() == want.GetName() &&
			live.GetNamespace() == want.GetNamespace() && live.GetUID() != "" {
			s.lease.Annotations[claim(want)] = string(live.GetUID())
		}
		if !matches(want, live) {
			return "", bundle.ErrConflict
		}
	}
	if err := s.record(ctx, ""); err != nil {
		return "", err
	}
	if err := s.verify(ctx, s.grants); err != nil {
		return "", err
	}
	if err := s.identity(ctx); err != nil {
		return "", err
	}
	seconds := tokenSeconds
	req := auth.TokenRequest{TypeMeta: meta.TypeMeta{APIVersion: "authentication.k8s.io/v1", Kind: "TokenRequest"},
		ObjectMeta: meta.ObjectMeta{UID: types.UID(s.lease.Annotations[claim(s.grants[0])])}, Spec: auth.TokenRequestSpec{ExpirationSeconds: &seconds}}
	var issued auth.TokenRequest
	if err := s.call(ctx, http.MethodPost, systemPath+"/serviceaccounts/"+bundle.Account+"/token", req, &issued); err != nil {
		return "", err
	}
	until := time.Until(issued.Status.ExpirationTimestamp.Time)
	if issued.Status.Token == "" || until <= 0 || until > time.Duration(tokenSeconds+5)*time.Second {
		return "", bundle.ErrIdentity
	}
	if err := s.verify(ctx, s.grants); err != nil {
		return "", err
	}
	return issued.Status.Token, nil
}

// Recheck the role and service account before name-based binding, and
// verify the complete set before and after TokenRequest.
func (s *session) verify(ctx context.Context, grants []object) error {
	for _, want := range grants {
		s.mark(&want)
		var live object
		if s.call(ctx, http.MethodGet, path(want), nil, &live) != nil {
			return bundle.ErrAPI
		}
		if !matches(want, live) || string(live.GetUID()) != s.lease.Annotations[claim(want)] {
			return bundle.ErrConflict
		}
	}
	return nil
}

// remove never substitutes a different UID or resource version, even if the
// new object has copied every annotation from the old one.
func (c *api) remove(ctx context.Context, p string, uid types.UID, rv string) error {
	if uid == "" || rv == "" {
		return ErrCleanup
	}
	opts := meta.DeleteOptions{Preconditions: &meta.Preconditions{UID: &uid, ResourceVersion: &rv}}
	if err := c.call(ctx, http.MethodDelete, p, opts, nil); err != nil && !errors.Is(err, errAbsent) {
		return ErrCleanup
	}
	if err := c.call(ctx, http.MethodGet, p, nil, &object{}); !errors.Is(err, errAbsent) {
		return ErrCleanup
	}
	return nil
}

func (s *session) revoke(ctx context.Context) error {
	if s.identity(ctx) != nil {
		return ErrCleanup
	}
	var current coord.Lease
	if s.call(ctx, http.MethodGet, leasePath, nil, &current) != nil || s.validate(&current) != nil || current.UID != s.lease.UID {
		return ErrCleanup
	}
	clean := true
	// Remove bindings first; attempt every independent revocation even if
	// one UID has changed. Deleting the SA invalidates its TokenRequests.
	for _, want := range slices.Backward(s.grants) {
		uid := s.lease.Annotations[claim(want)]
		if recorded := current.Annotations[claim(want)]; recorded != "" && recorded != uid {
			clean = false
			continue
		}
		if uid == "" && current.Annotations[pending] != want.GetKind() {
			continue
		}
		var live object
		err := s.call(ctx, http.MethodGet, path(want), nil, &live)
		if errors.Is(err, errAbsent) {
			continue
		}
		if err != nil || live.GetAnnotations()[binding] != string(current.UID) ||
			live.GetAnnotations()[target] != s.plan.Target.SystemUID ||
			uid == "" || string(live.GetUID()) != uid ||
			s.remove(ctx, path(want), live.GetUID(), live.GetResourceVersion()) != nil {
			clean = false
		}
	}
	if !clean {
		return ErrCleanup
	}
	return s.remove(ctx, leasePath, current.UID, current.ResourceVersion)
}
