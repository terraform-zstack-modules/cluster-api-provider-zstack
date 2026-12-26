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
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
)

func readinessHandler(t *testing.T, round *atomic.Int32) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		turn := round.Load()
		var payload string
		switch r.RequestURI {
		case "/api/v1/nodes":
			payload = `{"kind":"NodeList","apiVersion":"v1","metadata":{"resourceVersion":"42"},"items":[{"metadata":{"name":"first"}}]}`
		case systemApps + "daemonsets/" + agents:
			if turn == 0 {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			payload = `{"kind":"DaemonSet","apiVersion":"apps/v1","metadata":{"name":"calico-node","namespace":"kube-system","uid":"ds","generation":2},
 "status":{"observedGeneration":2,"desiredNumberScheduled":1,"updatedNumberScheduled":1,"numberAvailable":1,"numberReady":1}}`
		case deployments + controllers, deployments + dnsName:
			name := controllers
			count := 1
			observed := 2
			if r.RequestURI == deployments+dnsName {
				name = dnsName
				if turn == 1 {
					count = 0
				}
				if turn == 5 {
					observed = 1
				}
			}
			payload = fmt.Sprintf(`{"kind":"Deployment","apiVersion":"apps/v1","metadata":{"name":%q,"namespace":"kube-system","uid":"dep","generation":2},
 "spec":{"replicas":1},"status":{"observedGeneration":%d,"replicas":1,"updatedReplicas":1,"availableReplicas":%d,"readyReplicas":%d}}`, name, observed, count, count)
		case dnsPods:
			payload = `{"kind":"PodList","apiVersion":"v1","metadata":{"resourceVersion":"43"},"items":[{"metadata":{"namespace":"kube-system","labels":{"k8s-app":"kube-dns"}},
 "status":{"containerStatuses":[{"state":{"waiting":{"reason":"ErrImageNeverPull","message":"private"}}}]}}]}`
		case "/api/v1/namespaces/kube-system/services/kube-dns":
			payload = `{"apiVersion":"v1","kind":"Service","metadata":{"name":"kube-dns","namespace":"kube-system","uid":"dns"},"spec":{"clusterIP":"10.96.0.10"}}`
		case dnsSlices:
			if turn == 3 {
				http.Error(w, privateValue, http.StatusForbidden)
				return
			}
			if turn == 4 {
				payload = `{"kind":"EndpointSliceList","apiVersion":"discovery.k8s.io/v1","metadata":{"resourceVersion":"44","continue":"next"},"items":[]}`
				break
			}
			payload = `{"kind":"EndpointSliceList","apiVersion":"discovery.k8s.io/v1","metadata":{"resourceVersion":"44"},"items":[{"metadata":{
 "namespace":"kube-system","ownerReferences":[{"uid":"dns","controller":true,"kind":"Service","name":"kube-dns","apiVersion":"v1"}],"labels":{"kubernetes.io/service-name":"kube-dns"}},"endpoints":[{"addresses":["192.0.2.10"],"conditions":{"ready":true}}]}]}`
		default:
			t.Error("unexpected API path")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = fmt.Fprint(w, payload)
	}
}

func TestReadinessRelist(t *testing.T) {
	var round atomic.Int32
	f := apiFixture(t, readinessHandler(t, &round))
	reader := f.reader(t)
	for i := range int32(7) {
		round.Store(i)
		snap, err := reader.Readiness(t.Context(), &f.owner, &f.infra)
		if i == 3 || i == 4 {
			if err != ErrUnavailable || len(snap.Nodes) != 0 || snap.DNSPublished || !snap.ObservedAt.IsZero() {
				t.Fatal("reused stale or incomplete result")
			}
			continue
		}
		if err != nil || snap.ClusterUID != f.owner.UID || snap.ObservedAt.IsZero() || len(snap.Nodes) != 1 || !snap.Controllers.Ready {
			t.Fatal("missing observation")
		}
		if snap.Calico.Installed != (i != 0) || snap.Calico.Ready != (i != 0) || snap.DNS.Ready != (i != 1 && i != 5) || snap.DNSPublished != snap.DNS.Ready || snap.DNS.ImageBlocked == snap.DNS.Ready {
			t.Fatalf("unexpected component status at round %d", i)
		}
	}
}
