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

package webhook

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	admissionv1 "k8s.io/api/admission/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
	strict "sigs.k8s.io/json"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
)

// +kubebuilder:rbac:groups=infrastructure.cluster.x-k8s.io,resources=zstackclusterrequests,verbs=get;list;watch;patch
// +kubebuilder:rbac:groups=infrastructure.cluster.x-k8s.io,resources=zstackclusterrequests/status,verbs=patch
// +kubebuilder:rbac:groups=infrastructure.cluster.x-k8s.io,resources=zstackclusterrequests/finalizers,verbs=update
// +kubebuilder:webhook:path=/mutate-request,mutating=true,failurePolicy=fail,sideEffects=None,groups=infrastructure.cluster.x-k8s.io,resources=zstackclusterrequests,verbs=create,versions=v1alpha1,name=bind.request.infrastructure.cluster.x-k8s.io,admissionReviewVersions=v1,timeoutSeconds=5
// +kubebuilder:webhook:path=/validate-request,mutating=false,failurePolicy=fail,sideEffects=None,groups=infrastructure.cluster.x-k8s.io,resources=zstackclusterrequests;zstackclusterrequests/status,verbs=create;update;delete,versions=v1alpha1,name=validate.zstackrequest.infrastructure.cluster.x-k8s.io,admissionReviewVersions=v1,timeoutSeconds=5

// RegisterRequests uses uncached reads to bind declarations to live site grants.
func RegisterRequests(server webhook.Server, namespace, account string, api client.Reader) error {
	if api == nil || len(validation.IsDNS1123Label(namespace)) != 0 || len(validation.IsDNS1123Subdomain(account)) != 0 {
		return errors.New("request admission requires a management reader and service account")
	}
	g := requestGuard{site: SiteReader{API: api, SystemNamespace: namespace}, writer: "system:serviceaccount:" + namespace + ":" + account}
	server.Register("/mutate-request", &admission.Webhook{Handler: admission.HandlerFunc(g.bind)})
	server.Register("/validate-request", &admission.Webhook{Handler: g})
	return nil
}

type requestGuard struct {
	site   SiteReader
	writer string
}

// RequestOwner is a server-stamped binding. It cannot replace a fresh policy
// check, authenticated platform preflight or a request UID in a durable receipt.
type RequestOwner struct {
	Principal    string `json:"principal"`
	PrincipalUID string `json:"principalUID"`
	ConnectionID string `json:"connectionID"`
	PolicyUID    string `json:"policyUID"`
}

func ReadRequestOwner(obj *infra.ZStackClusterRequest) (RequestOwner, error) {
	var owner RequestOwner
	raw := obj.Annotations[infra.RequestOwnerAnnotation]
	unknown, err := strict.UnmarshalStrict([]byte(raw), &owner)
	if err != nil || len(unknown) != 0 || owner.Principal == "" || strings.HasPrefix(owner.Principal, "system:") || owner.ConnectionID == "" || owner.PolicyUID == "" {
		return RequestOwner{}, ErrSiteDenied
	}
	return owner, nil
}

func requestObject(raw []byte, req admission.Request) (*infra.ZStackClusterRequest, bool) {
	var obj infra.ZStackClusterRequest
	unknown, err := strict.UnmarshalStrict(raw, &obj)
	if err != nil || len(unknown) != 0 || len(validation.IsDNS1123Label(obj.Name)) != 0 ||
		obj.Namespace == "" || obj.Namespace != req.Namespace || obj.Name != req.Name ||
		obj.GenerateName != "" || len(obj.Labels) != 0 || len(obj.OwnerReferences) != 0 {
		return nil, false
	}
	return &obj, true
}

func (g requestGuard) approved(ctx context.Context, req admission.Request, obj *infra.ZStackClusterRequest) (RequestOwner, bool) {
	user := req.UserInfo
	if user.Username == "" || strings.HasPrefix(user.Username, "system:") {
		return RequestOwner{}, false
	}
	s := obj.Spec
	grant, err := g.site.Resolve(ctx, obj.Namespace, s.IdentityRef, s.PolicyRef, time.Now())
	if err != nil || grant.Policy.KubernetesVersion != s.KubernetesVersion ||
		len(ValidateReplicas(s.ControlPlaneReplicas, s.WorkerReplicas, grant.Policy.NodeQuota-1)) != 0 {
		return RequestOwner{}, false
	}
	return RequestOwner{Principal: user.Username, PrincipalUID: user.UID, ConnectionID: grant.Binding.ConnectionID, PolicyUID: grant.Binding.PolicyUID}, true
}

const requestDenied = "cluster request denied"

func (g requestGuard) bind(ctx context.Context, req admission.Request) admission.Response {
	obj, ok := requestObject(req.Object.Raw, req)
	if req.Operation != admissionv1.Create || req.SubResource != "" || !ok || len(obj.Annotations) != 0 || len(obj.Finalizers) != 0 {
		return admission.Denied(requestDenied)
	}
	owner, ok := g.approved(ctx, req, obj)
	if !ok {
		return admission.Denied(requestDenied)
	}
	encoded, err := json.Marshal(owner)
	if err != nil {
		return admission.Denied(requestDenied)
	}
	obj.Annotations = map[string]string{infra.RequestOwnerAnnotation: string(encoded)}
	modified, err := json.Marshal(obj)
	if err != nil {
		return admission.Denied(requestDenied)
	}
	return admission.PatchResponseFromRaw(req.Object.Raw, modified)
}

func (g requestGuard) Handle(ctx context.Context, req admission.Request) admission.Response {
	if g.allows(ctx, req) {
		return admission.Allowed("")
	}
	return admission.Denied(requestDenied)
}

func (g requestGuard) allows(ctx context.Context, req admission.Request) bool {
	var old *infra.ZStackClusterRequest
	var ok bool
	if req.Operation != admissionv1.Create {
		old, ok = requestObject(req.OldObject.Raw, req)
		if !ok || old.UID == "" {
			return false
		}
		owner, err := ReadRequestOwner(old)
		if err != nil {
			return false
		}
		mine := owner.Principal == req.UserInfo.Username && owner.PrincipalUID == req.UserInfo.UID
		// Cancellation must remain possible when a site grant expires.
		if req.Operation == admissionv1.Delete {
			return mine && req.SubResource == ""
		}
		if req.Operation != admissionv1.Update || (!mine && req.UserInfo.Username != g.writer) {
			return false
		}
	}
	obj, ok := requestObject(req.Object.Raw, req)
	if !ok || len(obj.Annotations) != 1 {
		return false
	}
	owner, err := ReadRequestOwner(obj)
	if err != nil {
		return false
	}
	if old == nil {
		if req.SubResource != "" || len(obj.Finalizers) != 0 {
			return false
		}
	} else {
		if old.UID != obj.UID || old.Annotations[infra.RequestOwnerAnnotation] != obj.Annotations[infra.RequestOwnerAnnotation] {
			return false
		}
		if req.UserInfo.Username == g.writer {
			return allowsManagerUpdate(req.SubResource, old, obj)
		}
		permitted := old.Spec
		permitted.WorkerReplicas = obj.Spec.WorkerReplicas
		if req.SubResource != "" || old.DeletionTimestamp != nil || obj.Spec != permitted || obj.Status != old.Status ||
			!slices.Equal(obj.Finalizers, old.Finalizers) {
			return false
		}
	}
	expected, ok := g.approved(ctx, req, obj)
	return ok && expected == owner
}

func allowsManagerUpdate(subresource string, old, obj *infra.ZStackClusterRequest) bool {
	if obj.Spec != old.Spec {
		return false
	}
	if subresource == "status" {
		s := obj.Status
		return slices.Equal(old.Finalizers, obj.Finalizers) && s.ObservedGeneration == obj.Generation &&
			(old.Status.ClusterUID == "" || old.Status.ClusterUID == s.ClusterUID) &&
			(old.Status.InfrastructureUID == "" || old.Status.InfrastructureUID == s.InfrastructureUID) &&
			(s.Phase != "Ready" || (s.ClusterUID != "" && s.InfrastructureUID != ""))
	}
	// Only acquire protection before deletion or release it during deletion.
	if subresource != "" || obj.Status != old.Status {
		return false
	}
	if old.DeletionTimestamp == nil {
		return len(old.Finalizers) == 0 && slices.Equal(obj.Finalizers, []string{infra.RequestFinalizer})
	}
	return slices.Equal(old.Finalizers, []string{infra.RequestFinalizer}) && len(obj.Finalizers) == 0
}
