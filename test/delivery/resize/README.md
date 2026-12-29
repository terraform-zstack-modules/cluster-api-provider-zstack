# 条件变更单一工作节点池

仅在可信平台进程运行。先用隔离命名空间的实际名称、集群名称和唯一的角色名替换 [RBAC 示例](rbac.yaml) 中的 team-a、demo、demo-workers 及相关引用。该主体可以列出该命名空间内的 Machine 和 MachineSet，只能写指定池的 scale。RBAC 不限制副本数，管理令牌和授权文件必须仅平台可读写，禁止交给请求方。测试后撤销绑定及角色并删除专用账号和临时材料。

平台预先提供管理端 target.json（server、caSHA256、systemUID）、CA 文件、短期 TokenRequest 令牌文件与以下授权。UID 取自原交付记录和专用 ServiceAccount，validUntil 为 UTC 到期时间。workerCapacity 是核对项目剩余额度后分配给该池的总上限，包含已有节点。平台在并发分配跨池额度时须先预留相应配额。

```json
{
  "namespace": "team-a", "name": "demo",
  "clusterUID": "<Cluster UID>", "infrastructureUID": "<ZStackCluster UID>",
  "poolUID": "<demo-workers UID>",
  "principal": "system:serviceaccount:team-a:resizer", "principalUID": "<SA UID>",
  "workerCapacity": 3, "validUntil": "<RFC3339>"
}
```

1. 在仓库根目录构建命令并查询。确认池身份、最新 generation 和实际就绪数。下例要求 D 指向本次专用的受保护临时目录。

```bash
umask 077
go build -o "$D/resize" ./test/delivery/resize/cmd
args=(-target "$D/target.json" -ca "$D/ca.crt" -token-file "$D/token" -grant "$D/grant.json")
"$D/resize" "${args[@]}" > "$D/status.json"
jq -e 'select(.Phase=="Converged") | {poolUID:.PoolUID,resourceVersion:.ResourceVersion,replicas:3}' "$D/status.json" > "$D/request.json"
```

2. 只提交一次。旧版本、池 UID 不匹配、目标低于 1 或超额度均拒绝。ResizeConflict 需要重新查询并重新决策。ResizeOutcomeUnknown 或连接中断时先查当前声明，不盲重试。

```bash
"$D/resize" "${args[@]}" -apply -request "$D/request.json"
"$D/resize" "${args[@]}"
```

3. 重复只读查询。Workers.Desired、Workers.Actual、Ready、成员数一致，ObservedGeneration 追上 Generation 且没有删除中的成员才显示 Converged。业务就绪另需新鲜的节点和服务探针。缩容前用新快照生成目标为 1 的请求。若遇 DrainBlocked，按 Deleting 中的 MachineUID、Reason 和 Action 检查 PDB，恢复健康副本或经授权调整策略，再观察上游重新驱逐。禁止跳过排空、移除终结器、直接删除 VM 或重复提交。Draining 表示删除仍在进行，详细阶段以各成员 Reason 为准。仅明确的当前代 CAPI 驱逐保护信号归因到 PDB。

## 验证范围

配置好 KUBEBUILDER_ASSETS 后运行 `go test -count=1 -run TestResizePool ./internal/delivery`。

- AC1 对照两个池，验证具名 scale 权限、完整对象写入拒绝、非目标池版本不变及受理与收敛分离。
- AC2 验证越权、旧版本、服务端并发冲突、非法数量和超额均不覆盖声明。
- AC3 由 envtest 的真实 kube-apiserver 执行 PDB 拒绝与解除后的驱逐。显式模拟 kubelet、PDB 控制器和 CAPI 的状态推进，检查阻塞、脱敏、未完成删除与最终收敛。此测试不启动云控制器。断公网 2→3→1、上游自动重试、节点身份与服务探针须在真实集群另验。
