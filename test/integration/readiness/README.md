# 业务网络前置检查

在仓库根目录运行以下离线回归。仅使用合成对象、一次性 TLS 服务及内存生成的证书，无需真实集群权限。

```sh
go test -count=1 ./internal/cloud/zstack ./internal/workload ./internal/services/cluster
```

- `TestReadbackRequiresProtectedOwner` 验证受保护 VM 的 Running 和 Stopped 均能按原绑定找回，只有 Running 通过运行状态检查。
- `TestReadinessRelist` 在同一读取器上依次模拟网络缺失、DNS 缺镜像、已恢复、权限失败、分页不完整、代次滞后和再次恢复。失败轮次不返回先前成功快照。
- `TestReadinessProgress`、`TestIdentityAndSchedulingFailures` 和 `TestOrdinarySchedulingEvidence` 分别核对分阶段阻塞、身份与副本冲突、普通 Pod 实际落点及恢复。

## 受信调用

1. 每轮重新核对[管理员登记](../../../docs/design/registration.md)，使用当前授权上下文和 [workload.Reader](../../../internal/workload/readiness.go)。以业务 Cluster、ZStackCluster、版本、当前目标 worker 数和逐机最新 [NodeEvidence](../../../internal/services/identity/providerid.go) 构造 [WorkloadTarget](../../../internal/services/cluster/workload.go)。实例状态取自受保护的精确查询，Node UID 取自已受保护的固定记录。禁止从缓存的成功状态补齐本轮缺项。
2. 调用 `cluster.ObserveWorkload(ctx, reader, target)`。读取器仅执行 GET，获取完整 Node 列表、Calico DaemonSet 与控制器 Deployment、CoreDNS Deployment。DNS 未就绪时通过 kube-system 的 DNS Pod 等待原因识别缺镜像；副本就绪后复核 kube-dns Service 及对应 UID 的就绪 EndpointSlice。网络缺失时，按[离线安装说明](../../../templates/addons/cni/README.md)在业务 API 可达后安装，无需等待 Node Ready。无外部 CCM 的组合若存在云初始化污点，应排查配置并走上游替换，禁止手工移除污点。
3. 展示本轮 `Blockers` 中的对象、阶段、原因和恢复动作。仅在 `CanProbe()` 通过后运行本轮普通探针。使用创建回执的 Pod UID、选定的 worker Node UID 和新读取的 Pod 调用 `CheckPlacement`。要求默认调度器、PodScheduled 为真、实际落点匹配，允许 Kubernetes 默认添加的 300 秒未就绪与不可达容忍。该检查不会部署、调度或修改任何 Pod。单 worker 只做降级检查，业务可用仍需同一集群 UID、版本和节点身份集合下独立的跨节点 Pod IP、ClusterIP 和域名响应证据。组件副本和 EndpointSlice 就绪不能证明实际域名解析成功。
