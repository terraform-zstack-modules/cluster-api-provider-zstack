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
	"time"

	g "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/gateway"
	mt "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/automation/maintenance"
)

// powerHistory checks both original Gateway actions against their journaled
// task and observation. Current power or BootID by itself cannot replace one.
func powerHistory(j mt.Record, e g.Evidence) bool {
	if (j.Phase != mt.Checking && j.Phase != mt.Complete) || j.RequestUID != e.RequestUID || j.InfrastructureUID != e.InfrastructureUID ||
		j.Original.Subject.Delivery.Create != e.Create || j.Running.After(time.Now()) || j.SingleControlPlane && !j.InterruptionObserved {
		return false
	}
	check := func(p g.PowerEvidence, action g.Action, id, task, state string, when time.Time) bool {
		expected := g.Target{RequestUID: j.RequestUID, InfrastructureUID: j.InfrastructureUID, Create: e.Create, OperationID: id, Action: action}
		return p.Target == expected && p.Completed && p.SessionRevoked && p.PowerState == state && p.TaskID == task && !when.IsZero() && p.ObservedAt.Equal(when)
	}
	return check(e.Stop, g.StopVM, j.StopID, j.StopTask, "Stopped", j.Stopped) && check(e.Start, g.StartVM, j.StartID, j.StartTask, "Running", j.Running)
}
