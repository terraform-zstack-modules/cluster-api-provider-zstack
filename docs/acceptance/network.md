# 业务集群网络验收

## 适用范围和权限

本轮使用标准 IPv4 kubeadm 集群、默认 `cluster.local` DNS 后缀、[离线 Calico](../../templates/addons/cni/README.md) 和已通过制品映射的节点镜像。按节点运行时锁定清单核对 CRI 中 `registry.k8s.io/e2e-test-images/busybox:1.36.1-1` 的 tag、manifest 和 config ID。运行前确认公网出口已禁用并单独留存出站审计。探针使用 `imagePullPolicy: Never`，仅靠这个字段无法签收断公网验收。

业务集群管理员预建独占的 `capz-probe` 命名空间，启用 restricted Pod Security，禁止注入 sidecar、代理、额外卷或资源默认值。仅允许受保护的运行器写入。短期令牌对应该命名空间的 `runner` ServiceAccount。业务侧只需要以下授权。

| 作用域 | 资源 | 动作 |
| --- | --- | --- |
| 集群 | nodes | list |
| 集群 | namespaces 中的 kube-system | get |
| 集群 | authentication.k8s.io 的 selfsubjectreviews、非资源路径 /version | create、get |
| capz-probe | pods、services | create、get、delete |

Pod 使用默认 ServiceAccount 且关闭凭据挂载。运行器不需要管理集群凭据、Pod 日志、exec、批量删除或资源补丁权限。命名空间与授权由管理员管理，不随每轮探针删除。

## 一轮操作

1. 从管理面受保护的登记导出目标 JSON。字段为 `Server`（已批准的 `https://<IPv4>:6443`）、`CASHA256`（CA PEM 文件字节的小写十六进制 SHA-256）、`Version`（含 v 前缀）、`ClusterUID`（CAPI Cluster UID）、`SystemUID`（同一业务端 kube-system UID）。另从[当前全量检查](../../test/integration/readiness/README.md)生成一次 `cluster.WorkloadReport` JSON，运行开始时须在一分钟内。目标、报告及凭据只在受保护目录保存。先在可信验收记录中标记新一轮进行中，防止中途失败仍沿用旧结论。
2. 在仓库根目录执行下列命令。变量均为本轮私有文件路径，输出路径须全新。擦除令牌按现场短期授权流程处理。调用方也可直接使用 [probe.Run](../../test/workload/probe/access.go)。

```sh
umask 077
set -C
go run ./test/workload/probe/cmd -apply -target "$TARGET" -report "$REPORT" \
  -ca "$CA" -token-file "$TOKEN_FILE" >"$ROUND_RECORD"
```

3. 保存本轮标准输出及退出状态，重新采集管理面与业务面证据。仅从受保护来源选择该集群**最新尝试**，用 [ProbeEvidence.Reason](../../internal/services/cluster/probe.go) 传入新报告、当前时间和平台设定的有效期。仅 `Passed` 支持业务就绪。命令退出零也可能是 `SingleWorker`，此时仅说明同节点三条路径工作。缺记录、失败、过期、节点替换、版本变化、同名异 UID 或清理未确认都应停止展示业务可用。普通查询只读记录，无需创建探针。

## 结果和回收

- 运行器在写入前核对目标 CA、运行身份、系统命名空间、版本和完整 Node 集合。服务端与客户端通过默认调度器的节点亲和性选择 worker，回读每个 Pod 的创建 UID、实际落点及调度条件。使用 UID 65532、只读根文件系统、BestEffort 和无特殊容忍，拒绝 memory-pressure 容忍。
- 服务端用 Downward API 只读文件提供当轮随机标记。客户端在 8080 端口依序向 Pod IP、ClusterIP、Service 完整域名发起请求。每条均严格比较正文，成功仅保留已知标记，失败记录 `Mismatch`、`Unavailable` 或缺测。客户端仅将固定判定写入终止消息。写后复查拓扑与版本。记录保留集群 UID、版本、轮次、起止时间、排序后的成员摘要、实际两端身份摘要及三项结果，不收集原始正文、IP、日志和凭据。
- 运行限时 150 秒。即使取消也另留 40 秒处理清理，按创建回执的 UID 前置条件删除两个 Pod 和一个 Service 并复查消失。对照轮前轮后差异，其他业务资源应保持原状。若无回执、强制中断或 `Cleaned=false`，按记录及审计核对 `server-<Round>`、`client-<Round>` Pod 和 `server-<Round>` Service。只有确认归属和原始 UID 后才可按 UID 清理，禁止按名称或标签批删。
- 调度失败时核对工作节点身份、污点与资源。Pod IP 失败检查 Pod 网络与 VXLAN，ClusterIP 失败检查 Service、EndpointSlice 和代理，域名失败检查 CoreDNS 和搜索域。错误响应应核对本轮服务选择器和制品来源。

## 验证边界

设置项目 envtest 资产后，运行 `go test -count=1 ./internal/services/cluster ./internal/automation/readiness/... ./test/workload/probe/...`。合成测试覆盖调度冲突、拉取策略漂移、特殊容忍、错误响应、DNS 失败、身份变化、降级和过期。envtest 核对 API 准入、UID 删除前置条件和同名替代对象保护。上述结果无法证明真实调度、跨节点转发、服务解析、镜像预置或公网隔离，须另行执行授权现场验收。
