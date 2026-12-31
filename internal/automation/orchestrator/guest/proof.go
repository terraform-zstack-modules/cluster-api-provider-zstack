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

package guest

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/netip"
	"syscall"
	"time"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	strict "sigs.k8s.io/json"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/cleanup"
	g "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	nv "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/nodeverify"
	reg "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/registration"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

func (f *frame) closed(ctx context.Context) bool {
	var reader g.PendingReader
	for _, s := range f.Router.Sites {
		if s.Site != f.Site {
			continue
		}
		r, ok := s.Journal.(g.PendingReader)
		if !ok || reader != nil {
			return false
		}
		reader = r
	}
	return g.WaitForIdle(ctx, reader, f.Site)
}

// Only a connection refusal or the listener closing an established TLS
// connection before negotiation counts. A deadline, a failed certificate
// check or an API error is not independent proof of an outage.
func (f *frame) interrupted(ctx context.Context) bool {
	ip, err := netip.ParseAddr(f.l.Host)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || f.l.Port != 6443 {
		return false
	}
	endpoint := netip.AddrPortFrom(ip, 6443)
	bounded, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{MinVersion: tls.VersionTLS12}}
	conn, err := d.DialContext(bounded, "tcp", endpoint.String())
	if err == nil {
		_ = conn.Close()
		return false
	}
	return bounded.Err() == nil && (errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, io.EOF))
}

// Only a complete metadata read of the pinned workload can prove that
// no bootstrap credentials remain. Never decode bootstrap payloads.
func (f *frame) revoked(ctx context.Context) bool {
	if f.w == nil {
		return false
	}
	var list meta.PartialObjectMetadataList
	list.SetGroupVersionKind(schema.GroupVersionKind{Version: "v1", Kind: "SecretList"})
	return f.w.api.List(ctx, &list, client.InNamespace(meta.NamespaceSystem), client.MatchingFields{"type": string(core.SecretTypeBootstrapToken)}, client.Limit(1)) == nil && len(list.Items) == 0 && list.Continue == "" && ctx.Err() == nil
}

func (r Controller) Revoked(ctx context.Context, t nv.Target) bool {
	f, err := r.resolve(ctx, t)
	if err != nil {
		return false
	}
	defer f.w.close()
	return f.revoked(ctx)
}

func (r Controller) Target(ctx context.Context, key client.ObjectKey) (nv.Target, types.UID, error) {
	var z infra.ZStackMachine
	if r.API == nil || r.Load == nil || r.API.Get(ctx, key, &z) != nil {
		return nv.Target{}, "", errDenied
	}
	rec, err := vm.ReadCreateRecord(&z)
	if err != nil {
		return nv.Target{}, "", errDenied
	}
	e, err := r.evidence(ctx, rec.Intent.Operation)
	if err != nil {
		return nv.Target{}, "", errDenied
	}
	p, l, h, err := r.Load(ctx, types.UID(e.RequestUID))
	if err != nil {
		return nv.Target{}, "", errDenied
	}
	f, err := r.bind(ctx, p, l, h, key)
	if err != nil || f.e.Create != e.Create || f.open(ctx, false) != nil {
		return nv.Target{}, "", errDenied
	}
	defer f.w.close()
	return f.t, f.w.system, nil
}

func (r Controller) CleanupFiles(ctx context.Context, t nv.Target) (*reg.CleanupFiles, error) {
	return r.cleanupFiles(ctx, t, r.Check(t))
}

func (r Controller) cleanupFiles(ctx context.Context, t nv.Target, check reg.ConfirmCleanup) (*reg.CleanupFiles, error) {
	var secret core.Secret
	if r.API == nil || r.CleanupUID == "" || r.API.Get(ctx, client.ObjectKey{Namespace: r.Namespace, Name: cleanup.SecretName}, &secret) != nil || secret.UID != r.CleanupUID || secret.DeletionTimestamp != nil {
		return nil, errDenied
	}
	id := t.Subject.Delivery.Create.Binding.VMUUID
	var pair reg.CleanupFiles
	for suffix, dst := range map[string]any{".grant.json": &pair.Grant, ".guest.json": &pair.Guest} {
		if extra, err := strict.UnmarshalStrict(secret.Data[id+suffix], dst); err != nil || len(extra) > 0 {
			return nil, errDenied
		}
	}
	if check == nil || !check(ctx, pair) {
		return nil, errDenied
	}
	return &pair, nil
}
