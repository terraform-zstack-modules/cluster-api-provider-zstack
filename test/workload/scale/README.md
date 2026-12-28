# 断公网扩缩容验收

仅对授权的独占测试集群操作。先确认单控制面、两个工作节点、池上限至少为三，已核对独占根盘、延迟回收与保留策略、没有待撤除的受托后端、WorkerCapacity 至少为 3，工作节点有预置的 BusyBox 镜像，控制面不可调度普通 Pod。保留管理端、节点和镜像服务在全程的公网阻断策略与请求审计。确认所有时钟同步，临时文件只允许操作者访问。

## 预先锁定现场目标

开始前由验收管理员从受保护的管理 API、交付回执、批准的版本清单和独立的项目内 VM 查询生成只读的 `target.json`。每个平台、每轮验收分别保存，禁止从待验收的 journey、合成样例或请求方提交的字段反推。保留独立来源、时间和授权记录供复核。只允许下列字段，大小写须一致。

| 字段 | 核对来源 |
| --- | --- |
| Platform | 登记连接的平台，取 `cloud` 或 `zsvirt` |
| ClusterUID、PoolUID、Pool | 管理集群中目标 Cluster 的 UID、MachineDeployment 的 UID 和名称 |
| EndpointSHA256 | 独立核验的业务 API 规范化 URL 字节摘要，64 位小写十六进制，无前缀，不含换行 |
| Version | 批准的 Kubernetes 版本，与 CNI 锁定版本完全一致 |
| InitialProviderIDs | 扩容前按受保护绑定核实的一个控制平面和两个工作节点的 providerID 字符串数组，顺序不限 |

每个 providerID 必须匹配 `zstack://<Platform>/<32 位小写十六进制 VM UUID>` 及同一 VM 的 `node-<UUID>`。管理对象、Machine、Node、PDB 和 Pod 的 UID 使用 Kubernetes API 返回的规范 UUID。检查器会将三个阶段的报告、探针、阻塞状态、运行与回收清单关联到同一目标，新增节点也须匹配该平台。独立目标文件必须由受信执行端控制。若调用方可以同时伪造两个文件，离线检查无法证明现场来源。

## 操作与证据

1. 按[受限扩缩](../../delivery/resize/README.md)查询单池。初始、扩容后、缩容后分别保存一次 Converged 输出为 Pool。在每个阶段用[状态工具](../../delivery/watch/README.md)的最新报告运行一轮[网络探针](../../../docs/acceptance/network.md)，保存 Probe，清理后一分钟内重新只读采集 Report。记录同一受信客户端实际使用的规范化 API URL 的 SHA-256 十六进制值 EndpointSHA256。按顺序填入 Initial、Expanded、Final。初始和扩容阶段要求跨节点 Passed，最终要求同一工作节点上的两个新 Pod 和新 Service 实测三条路径，结果为 SingleWorker。
2. 以最新池 UID 和资源版本只提交一次目标 3，确认原成员仍在并完成 Expanded。用独立业务集群凭据，在本轮新建的独占命名空间中用 kubectl create -f [drain.yaml](drain.yaml) 创建驱逐保护。记录本轮 BudgetUID，核实每个工作节点恰有一个受保护的 Ready Pod，PDB 当前代已生效且 disruptionsAllowed 为零。再提交目标 1。记录首次受保护 Pod 驱逐被拒的时间 DeniedAt、Pod UID（DeniedPodUID） 和随后查询到的 DrainBlocked 原始池状态 Blocked。按同一项目及受保护绑定独立读取控制面和三个工作 VM，记录仍运行的 providerID 数组 Running 及读取时间 CheckedAt。出现提前回收即停止验收。
3. 仅对确认属于本轮的 PDB 使用带 UID 和资源版本校验的 JSON Patch，将 maxUnavailable 从 0 调到 3，记录生效时间 ReleasedAt。若仅调到 1，反亲和约束会阻止替补 Pod 在剩余节点调度，后续驱逐可能持续阻塞。让上游自动重试，不干预 Machine、节点或实例删除。按驱逐响应和受保护 Pod 清单为两个离开者各记录一条 Evictions，包含 MachineUID、NodeUID、PodUID、BudgetUID 和成功受理时间 AcceptedAt。确认两个离开者在原项目中已按策略回收且根盘状态匹配，记录其 providerID 数组 Recycled 和时间 RetiredAt。确认剩余节点和控制面身份，清理本轮 Deployment、PDB 和专用命名空间，复核无残留，再完成 Final。若中途失败也要解除本轮保护并核实回收，不改动其他应用的策略。

## 检查

按 [journey](journey_test.go) 结构保存受保护 JSON，时间采用 RFC3339Nano。根据全程证据填写 EgressFenced、NeverPull、NoPublicPulls、PDBRestored。禁止将原始清单或凭据提交到仓库。检查器只读取操作者已核验的记录，无法自行证明云端来源或出站策略。

```sh
go test -count=1 -run '^TestScale(Journey|Target)$' ./test/workload/scale
CAPZ_SCALE_TARGET="$D/target.json" CAPZ_SCALE_EVIDENCE="$D/journey.json" \
  go test -count=1 -v -run '^TestScaleEvidence$' ./test/workload/scale
```

第一条覆盖合成正反例。第二条必须看到现场用例 PASS，两个环境变量均未设置时跳过，不计入验收。只提供一个文件、目标不匹配、字段重复或未知都会失败。
