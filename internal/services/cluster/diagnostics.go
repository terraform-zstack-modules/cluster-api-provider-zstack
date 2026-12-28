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

package cluster

import (
	"errors"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	capi "sigs.k8s.io/cluster-api/api/core/v1beta2"

	c "github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/cloud/contracts"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/identity"
	"github.com/terraform-zstack-modules/cluster-api-provider-zstack/internal/services/vm"
)

const (
	identityCondition = "NodeIdentityVerified"
	cleanupCondition  = "BootstrapCleanupComplete"
	bootstrapStage    = "Bootstrap"
	waitForBootstrap  = "WaitingForBootstrap"
	networkFailure    = "NetworkPreflightFailed"
	permissionFailure = "PermissionDenied"
	identityFailure   = "IdentityConflict"
	imageFailure      = "ImageUnavailable"
	pending           = "ProvisioningPending"
)

// ConditionDiagnostics is rebuilt on every authorized read. Only Ready
// contributes to existing availability gates. Additional conditions describe
// independent checks and cannot certify or authorize any cleanup.
type ConditionDiagnostics struct {
	Blockers   []Blocker
	Additional []Blocker
}

func diagnostic(object, stage, reason, action string) Blocker {
	// The object comes from authorized API metadata, never from a response body.
	if len(validation.IsDNS1123Subdomain(object)) != 0 {
		object = "Infrastructure"
	}
	return Blocker{Object: object, Stage: stage, Reason: reason, Action: action}
}

func stale(object string) Blocker {
	return diagnostic(object, "Observation", "ConditionStale", "重新读取当前对象和最新代次的条件，暂不依据旧状态操作")
}

// DiagnoseConditions projects only allowlisted codes. Never copy a Message,
// unrecognized Reason or arbitrary condition type into a published status.
func DiagnoseConditions(object string, generation int64, conditions []metav1.Condition) ConditionDiagnostics {
	var out ConditionDiagnostics
	for _, kind := range []string{capi.ReadyCondition, identityCondition, cleanupCondition} {
		var current *metav1.Condition
		duplicate := false
		for i := range conditions {
			cond := &conditions[i]
			if cond.Type != kind || generation <= 0 || cond.ObservedGeneration != generation {
				continue
			}
			if current != nil {
				duplicate = true
				break
			}
			current = cond
		}
		if current == nil || duplicate {
			if kind == capi.ReadyCondition {
				out.Blockers = append(out.Blockers, stale(object))
			} else if duplicate {
				out.Additional = append(out.Additional, stale(object))
			}
			continue
		}
		if current.Status == metav1.ConditionTrue {
			continue
		}
		switch kind {
		case capi.ReadyCondition:
			out.Blockers = append(out.Blockers, readyIssue(object, current.Reason))
		case identityCondition:
			out.Additional = append(out.Additional, nodeIssue(object, current.Reason))
		case cleanupCondition:
			out.Additional = append(out.Additional, cleanupIssue(object, current.Reason))
		}
	}
	return out
}

func readyIssue(object, reason string) Blocker {
	switch reason {
	case networkFailure, "NetworkUnsupported", "NetworkUnknown", "WaitingForAddress", "ExternalEndpointUnverified", "WaitingForExternalEndpoint":
		return diagnostic(object, networkStage, networkFailure, "核对项目 L3、地址预留、DHCP、路由及控制平面入口证书后复查")
	case waitForBootstrap, "BootstrapBlocked", "BootstrapUnavailable", "BootstrapChannelUnverified":
		return diagnostic(object, bootstrapStage, waitForBootstrap, "核对 CABPK 引用、所属机器和引导通道，禁止导出或重发原材料")
	case "BootstrapExpired", "JoinExpired", "UserDataTruncated", "BootstrapFailed":
		return diagnostic(object, bootstrapStage, "BootstrapFailed", "核实原实例与失败阶段，隔离旧机并撤销凭据，再按上游流程替换，禁止独立建群")
	case permissionFailure, identity.ErrAccessDenied.Error(), "CredentialExpired", "LoginFailed", "PermissionUnknown", "SecretUnavailable":
		return diagnostic(object, "Authorization", permissionFailure, "核对登记有效期、连接身份、管理集群 RBAC 与项目权限，按原连接轮转凭据")
	case imageFailure, "ImageNotFound", "ImageNotReady", "ImageDigestMismatch":
		return diagnostic(object, "Image", imageFailure, "核对目标项目镜像可见性、节点版本、导入记录和摘要，重新验证后再供应")
	case "BindingConflict", "UnknownOwner", "BindingImmutable", "ProjectMismatch", identityFailure:
		return diagnostic(object, identityStage, identityFailure, verifyOwner)
	default:
		return diagnostic(object, "Provisioning", pending, "重新核对当前声明、授权和原实例的任务及库存，结果未明前禁止重复提交")
	}
}

func nodeIssue(object, reason string) Blocker {
	switch reason {
	case "MachineIdentityConflict", "MachineLinkChanged", "InstanceIdentityMismatch", "InfrastructureIDMismatch",
		"MachineProviderIDMismatch", "NodeRefMismatch", "NodeUIDChanged", "NodeOwnerMismatch", "NodeAddressMismatch",
		"DuplicateProviderID", "NodeProviderIDMismatch", "NodeAddressConflict", "MetadataIdentityMismatch":
		return readyIssue(object, identityFailure)
	default:
		return diagnostic(object, identityStage, "IdentityUnverified", "重新读取原实例、节点 UID 和 CAPI NodeRef，不能仅凭名称或地址认领")
	}
}

func cleanupIssue(object, reason string) Blocker {
	switch reason {
	case vm.IsolationFailed, vm.IsolationPending:
		return diagnostic(object, bootstrapStage, reason, "核对原机并停止旧投递，确认隔离和凭据失效后再清除副本")
	case vm.CleanupFailed, vm.CleanupPending:
		return diagnostic(object, bootstrapStage, reason, "核对原实例的清理权限，仅重试撤除原副本并复查双通道不可读，禁止重新投递")
	case vm.CleanupUnavailable:
		return diagnostic(object, bootstrapStage, vm.CleanupUnavailable, "核对清理通道是否启用及原机投递登记，不能将通道缺失视为清理成功")
	case vm.WaitingForConsumption:
		return diagnostic(object, bootstrapStage, vm.WaitingForConsumption, "核对本次引导的独立消费证据和节点 UID，未确认前保留副本")
	default:
		return diagnostic(object, bootstrapStage, vm.CleanupUnverified, "核对清理通道是否启用及原机归属，缺少独立证据时不能认定清理成功")
	}
}

// DiagnoseLookupFailure handles a failed exact VM lookup. In particular,
// missing VM evidence does not imply a missing image or a safe retry.
func DiagnoseLookupFailure(object string, reason c.Reason, err error) Blocker {
	switch {
	case errors.Is(err, identity.ErrCredentialExpired), errors.Is(err, identity.ErrPermissionDenied),
		errors.Is(err, identity.ErrAccessDenied), errors.Is(err, identity.ErrPermissionUnknown),
		errors.Is(err, identity.ErrLoginFailed), reason == c.PermissionDenied, reason == c.CredentialExpired, reason == c.PermissionUnknown:
		return readyIssue(object, permissionFailure)
	case errors.Is(err, identity.ErrNetworkUnsupported), errors.Is(err, identity.ErrNetworkUnknown):
		return readyIssue(object, networkFailure)
	case errors.Is(err, identity.ErrBootstrapBlocked):
		return readyIssue(object, waitForBootstrap)
	case errors.Is(err, identity.ErrBindingImmutable), errors.Is(err, identity.ErrProjectMismatch),
		reason == c.ScopeMismatch, reason == c.Conflict:
		return readyIssue(object, identityFailure)
	default:
		return diagnostic(object, identityStage, "VMReadFailed", "按原连接、项目和绑定重新查询实例及归属，未确认前禁止重复提交或销毁")
	}
}
