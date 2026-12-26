# 查询交付进度

没有外部 CCM 却启用外部云初始化时，节点可能只公布主机名。此时查询保留 Machine 的 `NodeAddressMismatch`，并在同一 providerID 和 NodeRef 指向的 Node 上单独报告实测到的 `CloudInitializationPending` 污点。缺少内部地址本身不能证明云初始化阻塞。两项诊断都不授予节点身份或调度资格。

在可信构建环境从仓库根目录运行 `go build -o capz-status ./test/delivery/watch/cmd`。交付匹配管理机架构的二进制。运行时无需 go、kubectl 或外网源。

## 权限与受保护文件

复用[受控提交](../admission/README.md)的管理 API 目标 JSON 和 CA PEM。使用独立的短期 ServiceAccount 令牌。工具按操作系统权限隔离在受信管理端，使用服务端的[只读登记](../../../docs/design/registration.md)与审批，禁止由普通请求提供这些文件或指定读取任意集群。查询账户需要 API discovery 和以下权限。

| 范围 | 权限 |
| --- | --- |
| 管理集群 | get kube-system Namespace，create authentication.k8s.io SelfSubjectReview |
| 目标命名空间 | get Cluster、ZStackCluster、KubeadmControlPlane、MachineDeployment、MachineSet、Machine 和 ZStackMachine，list Machine 和 ZStackMachine。后者用于核对唯一的首台控制平面创建意图 |
| 同一命名空间的指定 Secret | get 已登记的连接与 CA、KCP 创建的目标集群 kubeconfig。按 resourceNames 限定，禁止 list、watch Secret |
| Cloud | 模块使用既有连接和原有能力检查，按受保护绑定精确读取 VM、项目归属和标签。查询端不发起供应、销毁或网络变更。退出前注销本轮会话 |
| 业务集群 | 经 KCP 凭据执行[既有只读检查](../../integration/readiness/README.md)的固定 GET 请求，无需探针命名空间写权限 |

持有上述 Secret 读取权限的主体能够接触高权限访问材料，不能直接下发给租户。使用管理 API 审计核对主体、时间和访问结果，不记录 Secret 正文。外部授权代理按目标过滤结果。完整终端输出含机器与节点标识，限授权管理员使用。不可公开归档。

在仓库外准备限时访问文件。以下占位值必须替换。使用提交回执核对两个 UID，`principalUID` 取自管理 API 的实际认证结果。有效期需覆盖本轮查询且不超过授权截止时间。`maxAgeSeconds` 是管理员明确批准的探针及观测有效时长，示例数值不代表产品指标。

```json
{
  "namespace": "team-a",
  "name": "demo",
  "clusterUID": "<Cluster UID>",
  "infrastructureUID": "<ZStackCluster UID>",
  "principal": "system:serviceaccount:team-a:status-reader",
  "principalUID": "<ServiceAccount UID>",
  "validUntil": "2000-01-01T00:00:00Z",
  "maxAgeSeconds": 300
}
```

## 观察、探针与复查

1. 以下命令每次直接重列管理对象并校验最新绑定、当前云端实例和业务 Node。变量都是文件路径。命令成功只代表完成一次观测。检查 Phase、Operations、ControlPlane、Workers、Blockers 与 Report。缺失或过旧的 generation 不能证明当前就绪。凭据或读取失败时停止显示历史成功。管理对象在查询中变化时重新执行。

```sh
umask 077
set -- -target "$MANAGEMENT_TARGET" -ca "$MANAGEMENT_CA" -token-file "$STATUS_TOKEN_FILE" \
  -access "$STATUS_ACCESS" -registration-file "$REGISTRATION_FILE"
./capz-status "$@"
```

2. 业务 API 可达后按[离线安装说明](../../../templates/addons/cni/README.md)部署 CNI，不等待业务可用。满足前置条件后，以下命令直接向[独立探针](../../../docs/acceptance/network.md)提供 WorkloadReport。只在命令成功后消费新文件。该命令不会启动探针。

```sh
./capz-status "$@" -report-only >"$REPORT"
```

3. 独立运行器在启动前将新尝试标记为进行中，完成后原子更新该项。受保护的 `PROBE_LOG` 为此集群历次 ProbeEvidence 组成的 JSON 数组，每轮保留一项，包含失败。进行中可仅记录 Round、StartedAt 和 ClusterUID。进程未能产生输出时，保留该尝试为未完成或记录失败，禁止退回上一轮。按 StartedAt 选择最新尝试，迟到的旧轮次不能覆盖它。重复轮次内容冲突、同时开始的不同最新尝试、未确认回收、过期或身份变化均阻塞。没有登记时省略参数或使用空数组，结果为 ProbeMissing。最新尝试通过且当前副本、调度、身份、CNI 和 DNS 均符合时，BusinessReady 才为 true。

```sh
./capz-status "$@" -probe-log "$PROBE_LOG"
```

## 观测延迟

可追加 `-actions "$ACTION_LOG"`。输入为当前平台及 Cluster UID 下受保护的 ActionEvent 数组。每次记录 ClusterUID、OperationID、CompletedAt、VisibleAt、Comparable。时间为 RFC3339Nano，缺测时省略对应时间。以平台审计确认动作完成时刻，禁止将请求发出、创建受理或建群冷启动当成平台完成。授权观测程序每次看到对应操作完成时，将本轮首次可见时间追加到记录。仅在已验证两个时钟可比时设置 Comparable 为 true。程序不推测外部完成时间，也不自动修改记录。

按集群和动作编号去重。Operations.Key 与 Latency.Samples.Key 对应。保留最早可见时间。不同的完成时间、时钟未确认或负时差单列为 Incomparable，缺失配对单列为 Missing，不补零。仅从有效样本按最近秩统计 P95Seconds，严格超过 60 秒单列 Over60，恰好 60 秒不超时。另行按平台确认至少 20 个动作和逐次硬限规则。工具不签收延迟指标。

## 复测

配置项目 envtest 资产后运行 `go test -count=1 ./internal/delivery ./internal/services/identity ./test/delivery/...`。TestLiveStatus 使用内存管理对象、实际登记和受保护绑定逻辑、模拟的 Cloud 精确查询与业务快照，验证 1+2 拓扑、网络缺失、重复只读查询和同名异 UID。TestStatusLatest 检查探针失效和恢复。TestStatusDiagnosis 覆盖五类故障及敏感消息抑制。TestWatchRelist 对每个事件、410 和断连重新读取；上层在 Follow 返回后以最新列表重新建立 watch。TestLatencySamples 检查首个可见时间、超时与缺测。上述合成样本不能作为现场网络验收或性能签收依据。
