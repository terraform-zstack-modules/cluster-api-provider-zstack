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
	"fmt"
	"testing"

	gw "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
)

func TestPowerClaimNotDispatched(t *testing.T) {
	for _, platform := range []c.Platform{c.Cloud, c.ZSvirt} {
		t.Run(string(platform), func(t *testing.T) {
			f := setup(t, platform)
			f.execute = func(ctx context.Context, cmd gw.Command) (gw.Result, error) {
				if cmd.Target.Action == gw.ReadOriginal {
					return f.dispatch(ctx, cmd)
				}
				return gw.Result{}, gw.ErrPowerNotDispatched
			}
			f.expect(t, "", ErrEvidence)
			_, row, err := f.load(t.Context(), f.permitValue.Machine)
			if err != nil || row != (Record{}) {
				t.Fatal("undispatched stop retained a claim")
			}
			first := f.state.Guest.AuditID
			f.execute = f.dispatch
			f.lost = true
			j := f.expect(t, Stopping, ErrUnknown)
			if first == j.BeforeAudit || j.StopTask != "" {
				t.Fatal("expected new challenge and lost stop response")
			}
			f.lost = false
			f.execute = func(ctx context.Context, cmd gw.Command) (gw.Result, error) {
				if cmd.Target.Action == gw.StartVM {
					return gw.Result{}, gw.ErrPowerNotDispatched
				}
				return f.dispatch(ctx, cmd)
			}
			got := f.expect(t, Stopping, ErrEvidence)
			j.StopTask = j.StopID
			_, stored, err := f.load(t.Context(), f.permitValue.Machine)
			if err != nil || got != j || stored != j {
				t.Fatal("lost original stop or read-back task")
			}
			f.execute = f.dispatch
			f.expect(t, Starting, nil)
			if f.stops != 1 || f.starts != 1 || f.reads != 2 {
				t.Fatal("unexpected power dispatch or missing read-back")
			}
		})
	}
}

func TestPowerClaimAmbiguous(t *testing.T) {
	for _, tt := range []struct {
		name string
		out  gw.Result
		err  error
	}{
		{"denied", gw.Result{}, gw.ErrDenied},
		{"unknown", gw.Result{}, gw.ErrUncertain},
		{"wrapped", gw.Result{}, fmt.Errorf("power: %w", gw.ErrPowerNotDispatched)},
		{"joined", gw.Result{}, errors.Join(gw.ErrPowerNotDispatched, gw.ErrUncertain)},
		{"pending", gw.Result{PowerPending: true}, gw.ErrPowerNotDispatched},
		{"accepted", gw.Result{Outcome: c.Accepted}, gw.ErrPowerNotDispatched},
		{"task", gw.Result{TaskID: id(33)}, gw.ErrPowerNotDispatched},
		{"invalid task", gw.Result{TaskID: "x"}, gw.ErrPowerNotDispatched},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := setup(t, c.Cloud)
			f.execute = func(context.Context, gw.Command) (gw.Result, error) { return tt.out, tt.err }
			f.expect(t, Stopping, ErrUnknown)
			f.execute = f.dispatch
			f.expect(t, Stopping, ErrUnknown)
			if f.stops != 0 || f.starts != 0 || f.reads != 1 {
				t.Fatal("reissued uncertain claim")
			}
		})
	}
}

func TestPowerClaimCAS(t *testing.T) {
	for _, replace := range []bool{false, true} {
		f := setup(t, c.Cloud)
		f.execute = func(ctx context.Context, _ gw.Command) (gw.Result, error) {
			cm, _, err := f.load(ctx, f.permitValue.Machine)
			if err != nil {
				t.Fatal(err)
			}
			if replace {
				if err = f.api.Delete(ctx, cm); err != nil {
					t.Fatal(err)
				}
				cm.UID = "replacement"
				cm.ResourceVersion = ""
				err = f.api.Create(ctx, cm)
			} else {
				cm.Labels = map[string]string{"changed": "yes"}
				err = f.api.Update(ctx, cm)
			}
			if err != nil {
				t.Fatal(err)
			}
			return gw.Result{}, gw.ErrPowerNotDispatched
		}
		f.expect(t, Stopping, ErrLedger)
		if replace {
			f.uid = "replacement"
		}
		f.execute = f.dispatch
		f.expect(t, Stopping, ErrUnknown)
		if f.stops != 0 || f.reads != 1 {
			t.Fatal("overwrote newer ledger")
		}
	}
}

func TestPermissionLostAfterClaim(t *testing.T) {
	f := setup(t, c.Cloud)
	f.unclaimed = func(_ context.Context, target gw.Target) bool { return target == f.permitValue.target(gw.StopVM) }
	calls := 0
	f.Resolve = func(ctx context.Context, m Machine) (Permit, error) {
		calls++
		if calls == 3 {
			return Permit{}, ErrDenied
		}
		return f.permitValue, nil
	}
	f.expect(t, "", ErrDenied)
	if f.stops != 0 || calls != 3 {
		t.Fatal("unexpected dispatch")
	}
	f.expect(t, Stopping, nil)
	if f.stops != 1 {
		t.Fatal("did not retry a known unsent stop")
	}
}

func TestOldPowerClaimPreventsRollback(t *testing.T) {
	f := setup(t, c.Cloud)
	calls := 0
	f.Resolve = func(context.Context, Machine) (Permit, error) {
		calls++
		if calls == 3 {
			return Permit{}, ErrDenied
		}
		return f.permitValue, nil
	}
	f.unclaimed = func(context.Context, gw.Target) bool { return false }
	f.expect(t, Stopping, ErrDenied)
	f.unclaimed = func(context.Context, gw.Target) bool { t.Fatal("old claim consulted on restart"); return true }
	f.expect(t, Stopping, ErrUnknown)
	if f.stops != 0 || f.reads != 1 {
		t.Fatal("reissued a prior claim")
	}
}
