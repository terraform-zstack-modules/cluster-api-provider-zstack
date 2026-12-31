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

package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
)

const systemNamespace = "kube-system"
const inventoryMode = "inventory"

// The output stays in the protected trial archive. A node's image list may
// be truncated by kubelet and cannot prove absence of network pulls.
type inventory struct {
	Request, Cluster, Infrastructure, SystemUID string
	ObservedAt                                  time.Time
	Nodes                                       []nodeInfo
	Pods, DaemonSets                            []component
}
type nodeInfo struct {
	Name, UID string
	Images    []core.ContainerImage
}
type component struct {
	Name, Namespace, UID, Node     string
	Images, ImageIDs, PullPolicies map[string]string
	Tolerations                    []core.Toleration
}

func getJSON(ctx context.Context, cl *http.Client, endpoint string, out any) error {
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if e != nil {
		return errUnavailable
	}
	resp, e := cl.Do(req)
	if e != nil {
		return errUnavailable
	}
	defer func() { _ = resp.Body.Close() }()
	const limit = 8 << 20
	b, e := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if e != nil || len(b) > limit || resp.StatusCode != http.StatusOK || json.Unmarshal(b, out) != nil {
		return errUnavailable
	}
	return nil
}

func project(name, uid string, spec core.PodSpec, status core.PodStatus) component {
	c := component{Namespace: systemNamespace, PullPolicies: map[string]string{}, Name: name, UID: uid, Node: spec.NodeName, Tolerations: spec.Tolerations, Images: map[string]string{}, ImageIDs: map[string]string{}}
	for _, items := range [][]core.Container{spec.Containers, spec.InitContainers} {
		for _, x := range items {
			c.Images[x.Name] = x.Image
			c.PullPolicies[x.Name] = string(x.ImagePullPolicy)
		}
	}
	for _, items := range [][]core.ContainerStatus{status.ContainerStatuses, status.InitContainerStatuses} {
		for _, x := range items {
			c.ImageIDs[x.Name] = x.ImageID
		}
	}
	return c
}

func inventoryFor(ctx context.Context, cl *http.Client, server string, n int) (inventory, error) {
	var nodes core.NodeList
	var pods core.PodList
	var sets appsv1.DaemonSetList
	if getJSON(ctx, cl, server+"/api/v1/nodes", &nodes) != nil || nodes.Kind != "NodeList" || nodes.APIVersion != "v1" || nodes.Continue != "" || len(nodes.Items) != n ||
		getJSON(ctx, cl, server+"/api/v1/namespaces/kube-system/pods", &pods) != nil || pods.Kind != "PodList" || pods.APIVersion != "v1" || pods.Continue != "" || len(pods.Items) == 0 ||
		getJSON(ctx, cl, server+"/apis/apps/v1/namespaces/kube-system/daemonsets", &sets) != nil || sets.Kind != "DaemonSetList" || sets.APIVersion != "apps/v1" || sets.Continue != "" || len(sets.Items) == 0 {
		return inventory{}, errUnavailable
	}
	return projectInventory(nodes, pods, sets)
}

func projectInventory(nodes core.NodeList, pods core.PodList, sets appsv1.DaemonSetList) (inventory, error) {
	var inv inventory
	for _, v := range nodes.Items {
		if v.Name == "" || v.UID == "" || v.DeletionTimestamp != nil || len(v.Status.Images) == 0 {
			return inventory{}, errUnavailable
		}
		inv.Nodes = append(inv.Nodes, nodeInfo{v.Name, string(v.UID), v.Status.Images})
	}
	for _, v := range pods.Items {
		if v.Namespace != systemNamespace || v.Name == "" || v.UID == "" || len(v.Spec.EphemeralContainers) > 0 {
			return inventory{}, errUnavailable
		}
		inv.Pods = append(inv.Pods, project(v.Name, string(v.UID), v.Spec, v.Status))
	}
	for _, v := range sets.Items {
		if v.Namespace != systemNamespace || v.Name == "" || v.UID == "" || v.DeletionTimestamp != nil {
			return inventory{}, errUnavailable
		}
		inv.DaemonSets = append(inv.DaemonSets, project(v.Name, string(v.UID), v.Spec.Template.Spec, core.PodStatus{}))
	}
	return inv, nil
}
