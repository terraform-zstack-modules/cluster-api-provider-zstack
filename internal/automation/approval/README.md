# 受限审批和节点配额

管理器使用未缓存的 Reader 和受保护管理命名空间。租户只能提交[集群申请](../../../docs/design/delivery-request.md)，不能读取或修改站点凭据、审批证据及配额。配置前先核验[站点身份与策略](../../../docs/design/identity-policy.md)。此包不注册控制器。

## 管理员预置

- 在管理器命名空间创建名为 `capz-profile-<策略 UID>` 的 ConfigMap。仅管理器读取、站点管理员写入。每条策略的 `profile.json` 对应 [Profile](resolver.go)，绑定策略代次、模板摘要、节点制品与导入目录、Calico 清单、两个角色的规格 UUID 和根盘容量、管理网络、业务网络、网络测量值、有效期。两个角色可选相同规格。当前要求平台存在可按 UUID 查询的规格。Cloud 使用项目受限子用户及已核验的 userUUID，ZSvirt 使用专属 Normal 账号，userUUID 为空。
- 同一对象的 `log.json` 保存 [LogReport](resolver.go)，与 Gateway 日志隔离证据对应。把原始文件字节的 SHA-256 以 `sha256:<小写十六进制>` 写入 profile 的 logDigest。报告须绑定同一后端、版本、账号、项目、镜像、L3 和配置摘要。租户不能自证。策略代次或现场版本变化须更新证据。
- 在同一管理命名空间预置唯一 ConfigMap `capz-node-quotas`。管理器只需 get 与 update 这个既有对象。以下为 `data["ledger.json"]` 的初始化结构，示例标识和有效期须替换为已授权的值。

```json
{
  "revision": 0,
  "budgets": {
    "cloud/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee": {
      "project": "project-a",
      "nodes": 6,
      "validUntil": "2030-01-01T00:00:00Z"
    }
  },
  "holds": {}
}
```

总额键为平台和认证账号 UUID，同账号只能映射一个项目，策略重建或同后端重复注册仍共用总额。节点数包括控制面。多个副本须共用同一个管理集群与账本。还需满足每条策略按 UID 计算的独立限额。容量变更保留现有 holds，使用最新 resourceVersion 更新。账本缺失、损坏或超出 ConfigMap 容量时停止审批并恢复原账本，禁止重置在用记录。

## 调用顺序

1. 取得申请 UID 和终结器后调用 `Resolver.Prepare`。通过管理 API 与平台受限会话核验，按请求 UID 使用乐观并发控制预留。只读目录查询结束即登出。未知写结果再次读取同 UID 对账。过期或撤权不会自动释放关联现存资源的额度。
2. 分配独立入口后，把原 Plan 和受保护的 EndpointApproval 传给 `ForSubmission`。它复核原快照，重查平台并执行完整 Preflight。上游必须另行核对租约持有人、请求 UID、模板摘要与实际提交主体。当前走 ExternalTCP，缺少受支持模式时停止。过期计划须重新准备。禁止记录整个 Plan。
3. 扩容先预留。缩容保持已用高水位，在按原池核实释放后调用 `ConfirmShrink`。取消须先对账全部资源，再在终结器仍存在时调用 `Release`，最后移除终结器。失败或结果未知的供应不能直接退还额度。

设置仓库指定的 KUBEBUILDER_ASSETS 后运行 `go test -count=1 ./internal/automation/approval`。测试使用真实 envtest 管理 API 和两种模拟 TLS 目录，不会连接用户平台。
