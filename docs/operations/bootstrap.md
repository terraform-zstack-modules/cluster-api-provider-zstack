# 引导故障诊断与恢复

## 读取当前诊断

1. 按[受控状态查询](../../test/delivery/watch/README.md)核对管理 API、命名空间、集群 UID、短期身份和只读登记。在授权管理端运行完整的 `capz-status` 查询。仅探针需要 `-report-only`，该输出仍使用原 `WorkloadReport` 格式。
2. 查看 `Blockers` 和可选的 `Diagnostics`。每条记录都含对象名 `Object`、阶段 `Stage`、稳定原因码 `Reason` 和恢复建议 `Action`。对象名来自当前受权对象的元数据。不要凭名称或地址认领资源。涉及变更时先重新核实连接、项目、集群和机器 UID、受保护的 VM 绑定及实际平台归属。
3. 按下表排查并重新读取。确认当前对象代次已被观察，原故障消失且新结果符合预期。不要根据旧输出重试写入。日常排查无需登录节点，不要导出或粘贴引导正文、令牌、平台响应、原始条件消息或 kubeconfig。

## 五类故障

| 阶段 | 原因码 | 恢复动作 |
| --- | --- | --- |
| Network | `NetworkPreflightFailed` | 核对项目 L3、DHCP、预留地址、管理端和节点回程、监听器与证书 SAN。修复后重新检查入口，禁止回退到首机地址 |
| Bootstrap | `WaitingForBootstrap`、`BootstrapFailed` | 核对 Machine 到 KubeadmConfig 及引导 Secret 的 UID 和版本。过期、截断或加入失败时核实原实例，隔离旧机并撤销旧票据，再通过上游控制器替换。禁止重发旧材料或在工作节点独立建群 |
| Authorization | `PermissionDenied` | 核对登记有效期、RBAC、连接和项目权限。通过原连接轮转凭据并复查旧会话已撤销。不得换项目、放宽权限或改用管理员绕过 |
| Image | `ImageUnavailable` | 核对目标平台和项目的导入记录、摘要、版本和可见性。先验证制品和角色，再恢复供应。VM 查询为空时不能据此推断镜像缺失 |
| Identity | `IdentityConflict` | 停止接管和销毁。核对预分配 UUID、项目、Machine UID、Node UID、providerID 和 NodeRef。排除同名、地址复用与重复认领后再观察 |

## 独立证据与恢复判据

`Blockers` 保留现有业务可用性检查。当前 `NodeIdentityVerified` 和 `BootstrapCleanupComplete` 的独立诊断放入 `Diagnostics`，没有补充项时省略该字段。补充项不改变现有探针准入。业务可用、补充项缺失或未配置清理通道均不能证明敏感副本已经清除。

- `IdentityUnverified` 要求重新读取原实例和节点身份。Node Ready、IP 可达和同名节点都不足以确认归属。
- `WaitingForConsumption` 要求确认本次投递已由本机消费，并匹配已核实的 Node UID。未确认前保留副本。
- `BootstrapIsolationPending` 或 `BootstrapIsolationFailed` 要求停止原机投递并隔离，确认旧凭据失效。
- `BootstrapRemovalPending` 或 `BootstrapRemovalFailed` 要求仅对原投递重试清理。撤除后分别复查平台和来宾通道不可读。
- `CleanupUnavailable` 或 `CleanupUnverified` 表示通道或证据不足。授权拒绝、超时和实例不可见都不能作为清理成功的证明。

查询逐轮重建诊断，只读取与当前 generation 相符的条件。缺失、过期或重复的 Ready 返回 `ConditionStale`。新代次恢复后，旧失败记录不会重新进入当前结果。未知 Ready 原因统一显示 `ProvisioningPending`，无法确定归属的查询显示 `VMReadFailed`。先回读原任务及实例，不自动重提操作。

## 验证范围

`go test -count=1 ./internal/services/cluster ./internal/delivery` 覆盖五类合成失败、单独清理状态、敏感标记、旧代次重放与恢复，以及探针报告严格解码。交付测试需按仓库 Makefile 设置 envtest 工具。合成诊断不能证明真实网络修复、凭据回收、入群或现场清理已完成。
