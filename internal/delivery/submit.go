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

// Package delivery creates a preflighted CAPI graph with create-only replay.
package delivery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"time"

	auth "k8s.io/api/authentication/v1"
	access "k8s.io/api/authorization/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	u "k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/controller-runtime/pkg/client"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/cluster"
	tcpcloud "github.com/terraform-zstack-modules/cluster-api-provider-zstack/templates/endpoint/cloud"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/templates/endpoint/zsvirt"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/templates/kubeadm"
)

type Replicas struct {
	Desired            int64
	Actual             *int64
	ObservedGeneration *int64
	Generation         int64
}

type Submission struct {
	ClusterUID, InfrastructureUID types.UID
	ControlPlane, Workers         Replicas
	Created                       int
}

const (
	prefix       = "infrastructure.cluster.x-k8s.io/"
	principalKey = prefix + "delivery-principal"
	requestKey   = prefix + "delivery-request"
	clusterKey   = prefix + "delivery-cluster"
	specKey      = prefix + "delivery-spec"
	templateKind = "ZStackMachineTemplate"
	clusterKind  = "Cluster"
	infraKind    = "ZStackCluster"
	poolKind     = "MachineDeployment"
	kcpKind      = "KubeadmControlPlane"
	capiGroup    = "cluster.x-k8s.io"
	nameField    = "name"
)

var (
	conflict        = &FieldError{Field: nameField, Reason: "NameConflict"}
	denied          = &FieldError{Field: "namespace", Reason: "AccessDenied"}
	changed         = &FieldError{Field: nameField, Reason: "DeclarationChanged"}
	invalidTemplate = &FieldError{Field: "template", Reason: "InvalidTemplate"}
	unknown         = &FieldError{Field: nameField, Reason: "ObservationUnavailable"}
	receiptError    = &FieldError{Field: "receipt", Reason: "ReceiptConflict"}
)

type pin struct {
	ClusterUID types.UID
	Request    string
}

type plan struct {
	seen                  map[string]types.UID
	api                   client.Client
	req                   Request
	approval              Approvals
	principal, hash, path string
	pin                   pin
	objects               []*u.Unstructured
	managed               *Journal
}

// Submitter pins the dedicated tenant service account used only by the
// managed path. The original user remains the owner of all seven objects.
type Submitter struct{ Name, UID string }

func (p *plan) authorizedActor(user auth.UserInfo) bool {
	a := p.approval
	if user.Username == "" || user.Username == "system:anonymous" {
		return false
	}
	if p.managed != nil && p.managed.Submitter != (Submitter{}) {
		actor := p.managed.Submitter
		return actor.Name != "" && len(validation.IsDNS1123Subdomain(actor.Name)) == 0 && actor.UID != "" &&
			user.Username == "system:serviceaccount:"+p.req.Namespace+":"+actor.Name && user.UID == actor.UID &&
			a.Principal != "" && !strings.HasPrefix(a.Principal, "system:") && a.PrincipalUID != "" && a.PrincipalUID != actor.UID
	}
	return a.Principal == user.Username && (a.PrincipalUID == "" || a.PrincipalUID == user.UID) &&
		(!strings.HasPrefix(user.Username, "system:serviceaccount:") || a.PrincipalUID != "")
}

// Journal belongs to one protected request UID. Checkpoint must merge only
// identical declaration/UIDs, and revalidate authorization before persisting.
// Once bound, SubmitManaged only reads the existing seven-object graph.
type Journal struct {
	Submitter           Submitter
	Original            Request
	Declaration         string
	Objects             map[string]types.UID
	BoundInfrastructure types.UID
	Checkpoint          func(context.Context, string, map[string]types.UID) error
}

// SubmitManaged shares Submit's authorization, admission and create-only plan.
// No caller-supplied tenant object or status is a permissible receipt.
func SubmitManaged(ctx context.Context, api client.Client, req Request, a Approvals, template []byte, j Journal) (Submission, error) {
	if j.Checkpoint == nil || req.Endpoint.Mode != externalTCP || j.Objects == nil ||
		(a.Endpoint.Available != (j.BoundInfrastructure == "")) {
		return Submission{}, receiptError
	}
	original := req
	if j.BoundInfrastructure != "" {
		original.Workers.Replicas = j.Original.Workers.Replicas
		if len(j.Objects) != 7 || j.Objects[infraKind+"/"+req.Name] != j.BoundInfrastructure ||
			string(j.Objects[clusterKind+"/"+req.Name]) != a.Endpoint.ApprovedClusterUID || !validExternalID(a.Endpoint.ExternalID) {
			return Submission{}, receiptError
		}
	}
	if original != j.Original {
		return Submission{}, changed
	}
	p := &plan{seen: maps.Clone(j.Objects), api: api, req: req, approval: a, managed: &j}
	if err := p.prepare(ctx, template); err != nil {
		return Submission{}, err
	}
	if j.BoundInfrastructure != "" {
		if len(p.seen) != len(j.Objects) {
			return Submission{}, receiptError
		}
		if err := p.checkpoint(ctx); err != nil {
			return Submission{}, err
		}
		return p.readback(ctx, Submission{ClusterUID: p.pin.ClusterUID})
	}
	return p.apply(ctx)
}

func (p *plan) checkpoint(ctx context.Context) error {
	if p.managed == nil {
		return nil
	}
	return p.managed.Checkpoint(ctx, p.hash, maps.Clone(p.seen))
}

func digest(b []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(b)) }

func fingerprint(v any) string {
	b, _ := json.Marshal(v)
	return digest(b)
}

// Submit requires a direct management client and a protected receipt path
// dedicated to this request. It never patches, deletes, or adopts objects.
func Submit(ctx context.Context, api client.Client, req Request, a Approvals, template []byte,
	receiptPath string) (Submission, error) {
	p := &plan{seen: map[string]types.UID{}, api: api, req: req, approval: a, path: receiptPath}
	if err := p.prepare(ctx, template); err != nil {
		return Submission{}, err
	}
	return p.apply(ctx)
}

func (p *plan) authorize(ctx context.Context) error {
	r, a := p.req, p.approval
	if r.Namespace == "" || len(validation.IsDNS1123Label(r.Namespace)) != 0 || a.Namespace != r.Namespace {
		return denied
	}
	if r.Name == "" || len(validation.IsDNS1123Label(r.Name)) != 0 || a.Name != r.Name {
		return &FieldError{Field: nameField, Reason: "InvalidTarget"}
	}
	review := &auth.SelfSubjectReview{}
	if p.api == nil || p.api.Create(ctx, review) != nil {
		return denied
	}
	user := review.Status.UserInfo
	if !p.authorizedActor(user) {
		return denied
	}
	p.principal = fingerprint([]string{user.Username, user.UID})
	if p.managed != nil && p.managed.Submitter != (Submitter{}) {
		p.principal = fingerprint([]string{a.Principal, a.PrincipalUID, user.Username, user.UID})
	}
	groups := map[string][]string{
		capiGroup:                     {"clusters", "machinedeployments"},
		"infrastructure." + capiGroup: {"zstackclusters", "zstackmachinetemplates"},
		"controlplane." + capiGroup:   {"kubeadmcontrolplanes"},
		"bootstrap." + capiGroup:      {"kubeadmconfigtemplates"},
	}
	for group, resources := range groups {
		for _, resource := range resources {
			for _, verb := range []string{"get", "create"} {
				check := &access.SelfSubjectAccessReview{}
				check.Spec.ResourceAttributes = &access.ResourceAttributes{Namespace: r.Namespace, Group: group, Resource: resource, Verb: verb}
				if p.api.Create(ctx, check) != nil || !check.Status.Allowed || check.Status.Denied || check.Status.EvaluationError != "" {
					return denied
				}
			}
		}
	}
	return nil
}

func (p *plan) prepare(ctx context.Context, template []byte) error {
	if err := p.authorize(ctx); err != nil {
		return err
	}
	// Do not disclose the incumbent's UID, owner, capacity, or changed fields.
	root := &u.Unstructured{}
	root.SetGroupVersionKind(schema.GroupVersionKind{Group: capiGroup, Version: "v1beta2", Kind: clusterKind})
	root.SetNamespace(p.req.Namespace)
	root.SetName(p.req.Name)
	_, err := p.get(ctx, root)
	if err != nil {
		return err
	}

	vars, err := Preflight(ctx, p.req, p.approval)
	if err != nil {
		return err
	}
	if digest(template) != p.approval.TemplateDigest {
		return invalidTemplate
	}
	raw, err := p.req.renderTemplate(template, vars)
	if err != nil {
		return invalidTemplate
	}
	original := p.req
	if p.managed != nil {
		// A later resize is authorized separately. Never use its desired count
		// to reconstruct the declaration of a bound, read-only graph.
		original = p.managed.Original
		vars["WORKER_MACHINE_COUNT"] = fmt.Sprint(original.Workers.Replicas)
	}
	p.hash = fingerprint([]any{p.principal, p.approval.ConnectionID, original, p.approval.TemplateDigest, p.approval.Endpoint.ID, p.approval.Artifact.PlatformImport.SourceDigest, vars})
	if err = p.readPin(); err != nil {
		return err
	}
	if err = p.render(raw); err != nil {
		return err
	}
	return p.inspect(ctx)
}

func (r Request) renderTemplate(template []byte, vars map[string]string) ([]byte, error) {
	if r.Endpoint.Mode == externalTCP {
		if r.Platform == string(infra.PlatformZSVirt) {
			return zsvirt.Render(template, vars)
		}
		return tcpcloud.Render(template, vars)
	}
	return kubeadm.Render(template, vars)
}

func (p *plan) render(raw []byte) error {
	d := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(raw), 4096)
	for _, kind := range []string{clusterKind, infraKind, templateKind, templateKind,
		kcpKind, "KubeadmConfigTemplate", poolKind} {
		obj := &u.Unstructured{}
		if d.Decode(obj) != nil || obj.GetKind() != kind || obj.GetNamespace() != p.req.Namespace || obj.GetName() == "" ||
			obj.GetUID() != "" || len(obj.GetAnnotations()) != 0 {
			return invalidTemplate
		}
		obj.SetAnnotations(map[string]string{principalKey: p.principal, requestKey: p.hash})
		p.objects = append(p.objects, obj)
	}
	if !errors.Is(d.Decode(&u.Unstructured{}), io.EOF) || p.objects[0].GetName() != p.req.Name {
		return invalidTemplate
	}
	return nil
}

func (p *plan) get(ctx context.Context, want *u.Unstructured) (*u.Unstructured, error) {
	got := &u.Unstructured{}
	got.SetGroupVersionKind(want.GroupVersionKind())
	err := p.api.Get(ctx, client.ObjectKeyFromObject(want), got)
	key := want.GetKind() + "/" + want.GetName()
	if apierrors.IsNotFound(err) {
		if p.seen[key] != "" {
			return nil, conflict
		}
		return nil, nil
	}
	if err != nil {
		return nil, unknown
	}
	if got.GetUID() == "" || got.GetDeletionTimestamp() != nil || got.GetAnnotations()[principalKey] != p.principal {
		return nil, conflict
	}
	if prev := p.seen[key]; prev != "" && prev != got.GetUID() {
		return nil, conflict
	}
	p.seen[key] = got.GetUID()
	return got, nil
}

func (p *plan) readPin() error {
	if j := p.managed; j != nil {
		if (j.Declaration == "" && len(j.Objects) != 0) || (j.Declaration != "" && j.Declaration != p.hash) {
			return receiptError
		}
		if id := j.Objects[clusterKind+"/"+p.req.Name]; id != "" {
			p.pin = pin{ClusterUID: id, Request: p.hash}
		}
		return nil
	}
	if p.path == "" {
		return receiptError
	}
	data, err := os.ReadFile(p.path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || json.Unmarshal(data, &p.pin) != nil || p.pin.ClusterUID == "" || p.pin.Request != p.hash {
		return receiptError
	}
	return nil
}

// Publish a fully written receipt without replacing a concurrent writer.
func (p *plan) record(uid types.UID) error {
	if uid == "" {
		return unknown
	}
	if p.pin.ClusterUID != "" {
		if p.pin.ClusterUID != uid {
			return receiptError
		}
		return nil
	}
	if p.managed != nil {
		p.pin = pin{ClusterUID: uid, Request: p.hash}
		return nil
	}
	f, err := os.CreateTemp(filepath.Dir(p.path), ".delivery-*")
	if err != nil {
		return receiptError
	}
	defer func() { _ = os.Remove(f.Name()) }()
	value := pin{ClusterUID: uid, Request: p.hash}
	err = json.NewEncoder(f).Encode(value)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err != nil || closeErr != nil {
		return receiptError
	}
	if err = os.Link(f.Name(), p.path); err != nil && !os.IsExist(err) {
		return receiptError
	}
	if p.readPin() != nil || p.pin != value {
		return receiptError
	}
	return nil
}

func (p *plan) inspect(ctx context.Context) error {
	var uid types.UID
	approved := types.UID(p.approval.Endpoint.ApprovedClusterUID)
	for i, want := range p.objects {
		got, err := p.get(ctx, want)
		if err != nil {
			return err
		}
		if i == 0 {
			if got != nil {
				uid = got.GetUID()
			}
			if p.pin.ClusterUID != "" && p.pin.ClusterUID != uid {
				return receiptError
			}
			if approved != "" && approved != uid {
				return conflict
			}
		}
		if got == nil {
			if p.managed != nil && p.managed.BoundInfrastructure != "" {
				return receiptError
			}
			if want.GetKind() == infraKind && !p.approval.Endpoint.Available {
				return conflict
			}
			if err = p.preview(ctx, want); err != nil {
				return err
			}
			continue
		}
		if i > 0 && uid == "" {
			return conflict
		}
		if err = p.verify(want, got, uid); err != nil {
			return err
		}
	}
	if uid != "" {
		return p.record(uid)
	}
	return nil
}

// Use API-server defaults, not local guesses. Controller-populated endpoints
// are accepted only at the reserved address. Read, never reset, a scaled pool.
func (p *plan) spec(obj *u.Unstructured) string {
	copySpec, found, err := u.NestedMap(obj.Object, "spec")
	if err != nil || !found {
		return ""
	}
	switch obj.GetKind() {
	case clusterKind, infraKind:
		ep, ok := copySpec["controlPlaneEndpoint"]
		if p.req.Endpoint.Mode == externalTCP && ok != (obj.GetKind() == clusterKind) {
			return ""
		}
		if ok {
			endpoint, ok := ep.(map[string]any)
			if !ok || endpoint["host"] != p.req.Endpoint.Host || endpoint["port"] != int64(p.req.Endpoint.Port) {
				return ""
			}
			delete(copySpec, "controlPlaneEndpoint")
		}
	case poolKind:
		if count, ok := copySpec["replicas"].(int64); !ok || count < 1 {
			return ""
		}
		delete(copySpec, "replicas")
	}
	return fingerprint(copySpec)
}

func (p *plan) preview(ctx context.Context, want *u.Unstructured) error {
	dry := want.DeepCopy()
	if err := p.api.Create(ctx, dry, client.DryRunAll, &client.CreateOptions{FieldValidation: metav1.FieldValidationStrict}); err != nil {
		if apierrors.IsAlreadyExists(err) {
			return unknown
		}
		return &FieldError{Field: want.GetKind(), Reason: "AdmissionFailed"}
	}
	checksum := p.spec(dry)
	if checksum == "" || !equality.Semantic.DeepDerivative(want.Object["spec"], dry.Object["spec"]) {
		return invalidTemplate
	}
	set(want, specKey, checksum)
	return nil
}

func set(o *u.Unstructured, key, value string) {
	annotations := o.GetAnnotations()
	annotations[key] = value
	o.SetAnnotations(annotations)
}

func (p *plan) verify(want, got *u.Unstructured, uid types.UID) error {
	a := got.GetAnnotations()
	if a[principalKey] != p.principal {
		return conflict
	}
	if a[requestKey] != p.hash {
		return changed
	}
	if got.GetKind() == clusterKind {
		if got.GetUID() != uid {
			return conflict
		}
	} else if uid == "" || a[clusterKey] != string(uid) {
		return conflict
	}
	for _, ref := range got.GetOwnerReferences() {
		if ref.Kind != clusterKind || ref.Name != p.req.Name || ref.UID != uid || !strings.HasPrefix(ref.APIVersion, capiGroup+"/") {
			return conflict
		}
	}
	if got.GetKind() == infraKind {
		if err := p.checkBinding(got, uid); err != nil {
			return err
		}
	}
	if a[specKey] == "" || a[specKey] != p.spec(got) {
		return changed
	}
	if expected := want.GetAnnotations()[specKey]; expected != "" && expected != a[specKey] {
		return changed
	}
	return nil
}

func (p *plan) checkBinding(obj *u.Unstructured, uid types.UID) error {
	var ic infra.ZStackCluster
	if runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, &ic) != nil {
		return conflict
	}
	b, bound, err := cluster.ReadBinding(&ic, uid)
	if err != nil {
		return conflict
	}
	if !bound {
		recovering := p.managed != nil && p.managed.BoundInfrastructure != "" &&
			ic.UID == p.managed.BoundInfrastructure && uid == p.pin.ClusterUID
		if (!p.approval.Endpoint.Available && !recovering) || ic.Spec.ControlPlaneEndpoint != nil {
			return conflict
		}
		return nil
	}
	reservation := p.approval.Endpoint.ID
	if p.req.Endpoint.Mode == externalTCP {
		reservation = ""
		if !validExternalID(b.ExternalID) || b.ExternalID != p.approval.Endpoint.ExternalID {
			return &FieldError{Field: hostField, Reason: "BindingRequired"}
		}
	}
	if p.approval.Endpoint.ApprovedClusterUID != string(uid) || b.Key.Scope.ConnectionID != p.approval.ConnectionID ||
		b.ReservationID != reservation || b.Endpoint.Host != p.req.Endpoint.Host || b.Endpoint.Port != p.req.Endpoint.Port {
		return &FieldError{Field: "endpoint.host", Reason: "BindingRequired"}
	}
	return nil
}

func (p *plan) apply(ctx context.Context) (Submission, error) {
	result := Submission{}
	for i, want := range p.objects {
		if i > 0 {
			root, err := p.get(ctx, p.objects[0])
			if err != nil || root == nil || root.GetUID() != p.pin.ClusterUID {
				return Submission{}, conflict
			}
			if err = p.verify(p.objects[0], root, p.pin.ClusterUID); err != nil {
				return Submission{}, err
			}
			set(want, clusterKey, string(p.pin.ClusterUID))
		}
		got, created, err := p.ensure(ctx, want)
		if err != nil {
			return Submission{}, err
		}
		if created {
			result.Created++
		}
		if i == 0 {
			if err = p.record(got.GetUID()); err != nil {
				return Submission{}, err
			}
			result.ClusterUID = got.GetUID()
		}
		if err = p.checkpoint(ctx); err != nil {
			return Submission{}, err
		}
	}
	return p.readback(ctx, result)
}

func (p *plan) readback(ctx context.Context, result Submission) (Submission, error) {
	for _, want := range p.objects {
		got, err := p.get(ctx, want)
		if err != nil {
			return Submission{}, err
		}
		if got == nil {
			return Submission{}, unknown
		}
		if err = p.verify(want, got, p.pin.ClusterUID); err != nil {
			return Submission{}, err
		}
		switch got.GetKind() {
		case infraKind:
			result.InfrastructureUID = got.GetUID()
		case poolKind:
			result.Workers = readReplicas(got)
		case kcpKind:
			result.ControlPlane = readReplicas(got)
		}
	}
	return result, nil
}

func (p *plan) ensure(ctx context.Context, want *u.Unstructured) (*u.Unstructured, bool, error) {
	got, err := p.get(ctx, want)
	if err != nil {
		return nil, false, err
	}
	created := false
	if got == nil {
		if p.managed != nil && p.managed.BoundInfrastructure != "" {
			return nil, false, receiptError
		}
		// A previously present object vanished between checks. Re-plan from
		// fresh reads instead of creating it without admission or UID continuity.
		if want.GetAnnotations()[specKey] == "" {
			return nil, false, unknown
		}
		if !time.Now().Before(p.approval.ValidUntil) {
			return nil, false, &FieldError{Field: "validUntil", Reason: "Expired"}
		}
		sent := want.DeepCopy()
		if err = p.checkpoint(ctx); err != nil {
			return nil, false, err
		}
		err = p.api.Create(ctx, sent, &client.CreateOptions{FieldValidation: metav1.FieldValidationStrict})
		created = err == nil
		if created {
			p.seen[want.GetKind()+"/"+want.GetName()] = sent.GetUID()
			if want.GetKind() == clusterKind {
				if err = p.record(sent.GetUID()); err != nil {
					return nil, false, err
				}
			}
		}
		// Includes lost replies and AlreadyExists. Never retry a POST blindly.
		got, err = p.get(ctx, want)
		if err != nil {
			return nil, false, err
		}
		if got == nil {
			return nil, false, unknown
		}
	}
	uid := p.pin.ClusterUID
	if want.GetKind() == clusterKind && uid == "" {
		uid = got.GetUID()
	}
	return got, created, p.verify(want, got, uid)
}

func readReplicas(o *u.Unstructured) Replicas {
	desired, _, _ := u.NestedInt64(o.Object, "spec", "replicas")
	out := Replicas{Desired: desired, Generation: o.GetGeneration()}
	if n, ok, _ := u.NestedInt64(o.Object, "status", "replicas"); ok {
		out.Actual = &n
	}
	if n, ok, _ := u.NestedInt64(o.Object, "status", "observedGeneration"); ok {
		out.ObservedGeneration = &n
	}
	return out
}
