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

package pool

import (
	"context"
	"encoding/json"
	"slices"

	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	strict "sigs.k8s.io/json"
)

const LedgerName = "capz-resizes"

type ledger struct {
	reader    client.Reader
	writer    client.Writer
	namespace string
	uid       types.UID
}

type record struct {
	Owner           Subject
	Generation      int64
	From, To        int32
	Version         string
	Original        []Member
	Done            bool
	DeferredRelease bool
}

func (j record) valid(r run) bool {
	if j.Owner != r.owner || j.Generation < 1 || j.Generation > r.generation || j.Generation == r.generation && j.To != r.want ||
		j.Version == "" || j.From < 1 || j.To < 1 {
		return false
	}
	if !j.Done && j.From > j.To {
		return int64(len(j.Original)) == int64(j.From) && unique(j.Original)
	}
	return len(j.Original) == 0
}

func (r run) load(ctx context.Context) (*core.ConfigMap, record, error) {
	var cm core.ConfigMap
	key := client.ObjectKey{Namespace: r.namespace, Name: LedgerName}
	if r.uid == "" || r.namespace == "" || r.namespace == r.owner.Target.Key.Namespace ||
		r.reader.Get(ctx, key, &cm) != nil || cm.UID != r.uid || cm.ResourceVersion == "" || cm.DeletionTimestamp != nil || len(cm.BinaryData) > 0 {
		return nil, record{}, ErrJournal
	}
	var j record
	if raw, ok := cm.Data[string(r.owner.Target.UID)]; ok {
		if extra, err := strict.UnmarshalStrict([]byte(raw), &j); err != nil || len(extra) != 0 || !j.valid(r) {
			return nil, record{}, ErrJournal
		}
	}
	return &cm, j, nil
}

// One CAS per transition. Never retry a scale through a ledger conflict.
func (r run) save(ctx context.Context, cm *core.ConfigMap, j record) error {
	if cm.Data == nil {
		cm.Data = map[string]string{}
	}
	key := string(r.owner.Target.UID)
	if j.Generation == 0 {
		delete(cm.Data, key)
	} else {
		data, err := json.Marshal(j)
		if err != nil || !j.valid(r) {
			return ErrJournal
		}
		cm.Data[key] = string(data)
	}
	size := 0
	for _, value := range cm.Data {
		size += len(value)
	}
	if size > core.MaxSecretSize || r.writer.Update(ctx, cm) != nil {
		return ErrJournal
	}
	return nil
}

// PendingShrink reads the same protected claim that was persisted before
// scale. It confers no authority over an arbitrary deleting Machine.
func PendingShrink(ctx context.Context, api client.Reader, namespace string, uid types.UID, q Query, want int32, member Member) bool {
	if api == nil || q.Target.UID == "" || q.PoolUID == "" || q.Generation < 1 || q.ResourceVersion == "" || want < 1 {
		return false
	}
	op := run{ledger: ledger{reader: api, namespace: namespace, uid: uid}, owner: q.Subject, generation: q.Generation, want: want}
	_, j, err := op.load(ctx)
	if err != nil || j.Done || j.Generation != q.Generation || j.From <= j.To || j.Version == q.ResourceVersion {
		return false
	}
	return slices.Contains(j.Original, member)
}
