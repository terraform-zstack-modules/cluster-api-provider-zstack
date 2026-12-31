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

package maintenance

import (
	"context"
	"errors"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	infra "github.com/terraform-zstack-modules/cluster-api-provider-zstack/api/v1alpha1"
	gw "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/controller"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

func TestAPIFences(t *testing.T) {
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	env := &envtest.Environment{UseExistingCluster: new(false), CRDDirectoryPaths: []string{"../../../config/crd/bases"}, ErrorIfCRDPathMissing: true}
	cfg, err := env.Start()
	must(err)
	t.Cleanup(func() { must(env.Stop()) })
	scheme := runtime.NewScheme()
	must(core.AddToScheme(scheme))
	must(infra.AddToScheme(scheme))
	api, err := client.New(cfg, client.Options{Scheme: scheme})
	must(err)
	cm := &core.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: LedgerName}}
	must(api.Create(ctx, cm))
	first, second := setup(t, c.Cloud), setup(t, c.Cloud)
	first.journal = journal{api, cm.Namespace, cm.UID}
	second.journal = first.journal
	second.permitValue.Original.Subject.Delivery.Create.Binding.VMUUID = id(91)
	stalled, _, err := second.load(ctx, second.permitValue.Machine)
	must(err)
	first.expect(t, Stopping, nil)
	if _, err = second.begin(ctx, stalled, second.permitValue.Machine); !errors.Is(err, ErrLedger) || second.stops != 0 {
		t.Fatal("stale contender stopped a second VM")
	}
	second.expect(t, "", ErrBusy)
	old := first.Receipt
	first.Receipt = func(ctx context.Context, target gw.Target) (Receipt, error) {
		rec, err := old(ctx, target)
		rec.TaskID = id(92)
		return rec, err
	}
	first.expect(t, Stopping, ErrUnknown)
	first.Receipt = old
	first.expect(t, Starting, nil)
	first.expect(t, Checking, nil)
	first.expect(t, Checking, nil)
	first.expect(t, Complete, nil)
	second.expect(t, Stopping, nil)
	second.uid = "changed"
	second.expect(t, "", ErrLedger)
	if first.stops != 1 || first.starts != 1 || second.stops != 1 {
		t.Fatal("lost serialized execution")
	}

	target := first.after
	must(api.Create(ctx, &core.Namespace{ObjectMeta: metav1.ObjectMeta{Name: target.Infrastructure.Namespace}}))
	obj := &infra.ZStackMachine{ObjectMeta: metav1.ObjectMeta{Namespace: target.Infrastructure.Namespace, Name: target.Infrastructure.Name, Annotations: map[string]string{infra.NodeUIDAnnotation: string(target.Subject.NodeUID)}}}
	obj.Spec.MachineParameters = infra.MachineParameters{NetworkID: id(6), ImageID: id(7), RootDiskGiB: 16, OfferingID: id(20)}
	must(api.Create(ctx, obj))
	target.Subject.MachineInfrastructureUID = obj.UID
	first.API = api
	if first.signed(ctx, target, id(51)) {
		t.Fatal("missing controller acceptance")
	}
	cond := metav1.Condition{Type: "BootstrapCleanupComplete", Status: metav1.ConditionTrue, Reason: vm.CleanupConfirmed, Message: controller.CleanupReceipt(obj.UID, target.Subject.NodeUID, id(51)), ObservedGeneration: obj.Generation, LastTransitionTime: metav1.NewTime(time.Now())}
	obj.Status.Conditions = []metav1.Condition{cond}
	must(api.Status().Update(ctx, obj))
	if !first.signed(ctx, target, id(51)) {
		t.Fatal("current status rejected")
	}
	if first.signed(ctx, target, id(52)) {
		t.Fatal("controller receipt for another audit accepted")
	}
	target.Subject.NodeUID = "new"
	if first.signed(ctx, target, id(51)) {
		t.Fatal("foreign Node accepted")
	}
}
