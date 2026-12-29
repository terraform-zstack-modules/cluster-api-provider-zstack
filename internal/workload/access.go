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

package workload

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"slices"

	auth "k8s.io/api/authentication/v1"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	configv1 "k8s.io/client-go/tools/clientcmd/api/v1"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
)

// AccessPin is independent of the Secret. CA is the approved public cluster CA PEM.
type AccessPin struct {
	KCPUID, SecretUID, ManagementUID, SystemUID types.UID
	CA                                          []byte
}

// Deliver obtains fresh, UID-bound KCP credentials. The recipient is called
// once, synchronously, only after the API and a second management read agree.
func (r Reader) Deliver(ctx context.Context, owner *clusterv1.Cluster, target *infra.ZStackCluster, pin AccessPin, send func([]byte) error) error {
	if owner == nil || target == nil || r.Management == nil || r.Authorize == nil || send == nil || pin.KCPUID == "" || pin.SecretUID == "" || pin.ManagementUID == "" {
		return ErrUnavailable
	}
	load := func() ([]byte, error) {
		var c clusterv1.Cluster
		var z infra.ZStackCluster
		if !r.live(ctx, owner, &c) || !r.live(ctx, target, &z) || !linked(&c, &z) || r.Authorize(ctx, &c, &z) != nil {
			return nil, ErrUnavailable
		}
		return r.pinnedCredentials(ctx, &c, &pin)
	}
	data, err := load()
	if err != nil {
		return ErrUnavailable
	}
	defer clear(data)
	var raw configv1.Config
	defer wipe(&raw)
	ep := owner.Spec.ControlPlaneEndpoint
	cfg, err := parseTLS(data, owner.Name, "https://"+ep.String(), &raw)
	if err != nil || !exactPEM(&raw, pin.CA) {
		return ErrUnavailable
	}
	api := newAPI(cfg, ep)
	defer api.client.CloseIdleConnections()
	if !api.authenticate(ctx, pin) {
		return ErrUnavailable
	}
	current, err := load()
	defer clear(current)
	if err != nil || !bytes.Equal(data, current) || ctx.Err() != nil {
		return ErrUnavailable
	}
	// Normalize before export. Do not relay YAML comments or trailing documents.
	out, err := json.Marshal(&raw)
	defer clear(out)
	if err != nil || send(out) != nil {
		return ErrUnavailable
	}
	return nil
}

func exactPEM(raw *configv1.Config, ca []byte) bool {
	if !bytes.Equal(raw.Clusters[0].Cluster.CertificateAuthorityData, ca) {
		return false
	}
	user := raw.AuthInfos[0].AuthInfo
	for _, value := range [][]byte{ca, user.ClientCertificateData, user.ClientKeyData} {
		block, rest := pem.Decode(value)
		if block == nil || len(block.Headers) != 0 || len(rest) != 0 || !bytes.Equal(pem.EncodeToMemory(block), value) {
			return false
		}
	}
	return true
}

func (api *workloadAPI) authenticate(ctx context.Context, pin AccessPin) bool {
	var ns core.Namespace
	if api.get(ctx, "/api/v1/namespaces/kube-system", &ns) != nil || ns.Name != metav1.NamespaceSystem || ns.UID == "" || ns.UID == pin.ManagementUID ||
		ns.DeletionTimestamp != nil || (pin.SystemUID != "" && ns.UID != pin.SystemUID) {
		return false
	}
	var review auth.SelfSubjectReview
	if api.request(ctx, http.MethodPost, "/apis/authentication.k8s.io/v1/selfsubjectreviews", bytes.NewReader([]byte(`{"kind":"SelfSubjectReview","apiVersion":"authentication.k8s.io/v1"}`)), http.StatusCreated, &review) != nil {
		return false
	}
	u := review.Status.UserInfo
	return u.Username == "kubernetes-admin" && slices.Contains(u.Groups, "system:masters")
}
