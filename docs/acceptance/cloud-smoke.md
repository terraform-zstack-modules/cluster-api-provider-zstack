# Cloud 离线交付与删除冒烟验收

v0.1 在获准的隔离 Cloud 项目复核一次 1+2 交付，并在两个独立 1+1 集群分别验证身份和调度故障。每个集群单独审批、登记、取证和回收。不得更改生产资源、借用正常集群注入故障或用合成记录代替现场。此次范围不包括高可用切换、多轮性能签收或其他平台。

## 先演练，再分配资源

在已锁定依赖的可信构建机、仓库根目录运行。测试只读文件，既不调用 Cloud 也不直接发起 Kubernetes 操作。准备阶段不设置现场路径。单独保存源码版本、测试结果和演练时间。

```sh
unset CAPZ_CLOUD_SMOKE CAPZ_MANAGEMENT_EVIDENCE
go test -v -count=1 ./test/e2e/cloud
CAPZ_SMOKE_EXAMPLE=1 go test -v -count=1 -run '^TestCloudPreparation$' ./test/e2e/cloud |
  sed -n 's/^EXAMPLE //p'
```

预期合成正例、严格解码、拒绝用例及管理报告测试通过，现场测试跳过。第二条命令打印完整合成 JSON，仅用于理解[字段定义和判据](../../test/e2e/cloud/smoke_test.go)。演练不计入真实轮次。若真实记录缺项，应停止验收并回查原始审计，禁止从样例补值。

## 正常交付

1. 记录两个独立制品的发布版本、文件 SHA-256 和压缩字节数，核对[节点导入](../images/node-catalog.md)、业务运行时锁和出站边界。复用已签收的同一管理制品首启报告。检查首次启动前已封网、无额外缓存、全套镜像就绪、无集群与登记、重启身份稳定、隔离克隆没有继承凭据和标记。核实本轮管理 VM 的 K3s、证书、CAPI、控制平面、引导、基础设施控制器及准入服务健康，确认管理器版本。内网管理 API、Cloud、元数据、DNS 和时间服务可达。验证外部源被阻断并持续审计两侧公网拉取和依赖计数。缺少预置镜像或网络证据时停止。
2. 保存创建前资源清单，按[审批与预检](../design/delivery-preflight.md)、[管理员提交](../../test/delivery/admission/README.md)提交一个控制平面和两个工作节点。保存请求摘要、提交时间、Cluster 与 ZStackCluster UID。按[受保护登记](../design/registration.md)绑定确权的项目、连接、镜像、固定入口和有效期。由控制器及 kubeadm 初始化，禁止 SSH 补装。提交超时先凭回执和原 UID 查证，禁止按名称重建。
3. 业务 API 经认证可达后，按[受控访问](../../test/delivery/access/README.md)核验独立 CA、目标端点证书和业务 kube-system UID，仅向授权进程交付该集群的 kubeconfig。对同一目标另行发起未授权访问，确认拒绝、非零退出及无凭据输出。保存两份脱敏审计的摘要。业务管理员证书不得充当探针或安装器凭据。
4. 确认 kubeadm 配置已发布，在业务节点尚未全部 Ready 时记录节点快照并按[离线 Calico 安装](../../templates/addons/cni/README.md)执行。记录 API 可达、首次投递时间以及投递前 Ready 数量。保存原清单摘要和受控安装审计。按[状态查询](../../test/delivery/watch/README.md)重新读取受保护的精确 VM、专属根盘、Machine 和业务 Node，核实 1+2 身份、版本、CNI、DNS 和工作节点可调度。逐个记录 Ready 的首次确认时间。检查无外部 CCM、无云初始化污点。
5. 探针前保存一次全量状态，预期 `ProbeMissing` 且 `BusinessReady=false`。从同一目标新取 `-report-only`，按[网络验收](network.md)在独占命名空间启动预置 BusyBox 探针。使用普通 Pod、默认调度、无额外容忍和 `Never`，核验服务端与客户端落在不同工作节点。记录按启动时间升序的受保护尝试，包含失败，禁止只选历史成功。要求三条路径均返回本轮标记，确认探针 Pod 和 Service 已回收。用相同 `-probe-log` 重新独立查询两次，仅当最新轮有效、成员不变且两次均显示 `Passed` 与业务可用才通过。按业务 API 审计确认只读查询未增删探针。

`FirstResponseAt` 取受信观察端首次读到客户端成功终止、三条路径均匹配的时间。若只具备完成记录，用首个成功探针的 `FinishedAt` 作为上界，并在私有记录标明测量方法。减去 `SubmittedAt` 得出从提交到首次确认的耗时上界，不能作为首字节延迟。所有时间使用校时后的 UTC RFC3339 格式，以 Z 结尾。

## 首次引导超时

首次启动时，kubeadm 需要向刚启动的 API 服务提交管理员角色绑定。慢速环境可能在证书就绪后仍无法及时完成这一步。[集群模板](../../templates/cluster-template.yaml)将首次初始化的 `kubernetesAPICallSeconds` 设为 300。这个值控制 kubeadm 的 API 重试窗口，不保证单次请求可持续五分钟。部署前按模板实际字节重新核准摘要。已提交的旧引导数据不会随模板自动更新。

遇到 `wait-control-plane` 超时，分别核实引导完成记录、业务 API 授权、`kubeadm-config` 和工作节点引导状态。仅能访问 API 时仍不能签收。保留失败记录，按原 UID 回收本轮资源，使用新的审批和身份重新验证。不得通过 SSH 补跑引导或覆盖失败回执。

## 两次独立故障

各自在全新的命名空间、Cluster UID 和独占入口下按上述流程创建 1+1 集群，先核对身份和调度基线，不引用其他集群的探针。仅在各自明示授权范围注入单一故障。保存注入前后对象、管理审计、最新查询的 `Blockers`、恢复提示及各自清理结果。仅无探针或单工作节点导致不可用不足以证明诊断有效。两次都必须观测到 `BusinessReady=false`。

| 注入及检查 | 阶段和原因 | 对应恢复动作 |
| --- | --- | --- |
| 在隔离业务 API 中创建受控冲突 Node，使用同集群工作节点已有的 providerID。确认同一身份实际匹配多项 | Identity / DuplicateProviderID | VerifyIdentity。停止接管，核对原 Machine 绑定、VM UUID、providerID 与 NodeRef。只按创建回执和 UID 清理已确权的故障对象 |
| 在另一集群复现无外部 CCM 的错误云初始化模式，核实工作节点携带 uninitialized 污点且影响普通调度 | Scheduling / CloudInitializationPending | ReplaceNode。核对 kubelet 配置与镜像，按上游替换或独立销毁该故障集群。禁止手动移除污点或增加容忍 |

若仅模拟污点，应明确标明仅验证调度症状，不得签收完整初始化模式。故障对象和事件留在相应隔离域，不能用人为修改状态或探针结果通过检查。

## 原 UID 删除与恢复

分别核对每个集群删除前的 VM、专属根盘、受保护所有权、探针、共享、借用和保留项。撤销临时访问并确认探针消失。按[回收授权](../design/registration.md)先核实 VM 和根盘策略为 Delay，取得独立删除授权，再以原 UID 为前提删除对应 Cluster。保留连接、控制器登记和必要的查询权限直到终结器完成。禁止删除共享网络、借用入口或保留镜像，禁止 Expunge。

检查原 Cluster 和子资源退出，按受保护 UUID 独立回读每台 VM 为 Destroyed、原专属根盘为 Deleted。单列回收站中的可恢复资源和计费期限，不记为彻底消失。比较建立前与删除后的同范围清单，逐项解释差异并确认未解释残留为零。完成后撤销临时登记和授权，依现场规程销毁临时凭据。发现归属不明、单次 404、回执丢失、权限不足或策略变化时停止写入，保存原绑定、操作回执和审计，恢复同一目标的读权限后复核。不得重发不确定操作、强拆终结器或覆盖冲突对象。

## 脱敏复核

原始材料留在受控现场。受信采集者从审计和独立读回结果生成新 JSON。两个输入各不超过 1 MiB。每个字段均须出现，包括 false 和 0。未知、重复、空值、自由文本诊断均拒绝。以受控渠道核对文件来源与完整性。摘要仍具有关联性，禁止将现场文件或凭据提交仓库。

| 字段 | 取值约定 |
| --- | --- |
| Mode、Management、Node、ManagementReportSHA256 | 真实记录使用 cloud。仅填写公开发布版本。管理制品与 8.4 报告逐项匹配，报告摘要按原文件字节计算 |
| Namespace、ClusterUID、InfrastructureUID、Request、Endpoint、Access | 敏感标识按原始 UTF-8 字节取 SHA-256，摘要一律 64 位小写十六进制，无前缀。请求和审计按归档文件字节计算，端点取完整 HTTPS 源站，CA 取独立 PEM 字节 |
| Version、CNIManifest、Nodes | 版本含 v 前缀。清单取锁定的 calico.yaml 文件摘要。Machine 取 UID，VM、Root 取各自 UUID，ProviderID 取完整字符串，Node 和 NodeRef 各取节点名并分别摘要。Verified 需同时核对固定 Node UID。Member 直接取 [ProbeIdentity](../../internal/services/cluster/probe.go)，不二次摘要 |
| Before、After、Repeat、Attempts、MaxAgeSeconds | 从三次真实查询结果取同名状态、观测时间和报告身份。Members 取排序的 ProbeMembers。尝试记录沿用 ProbeEvidence，只有 ClusterUID 替换为相同摘要。沿用已批准的有效期。轮次冲突、缺少落点或清理未证实均阻塞 |
| Negative、Deletion | 每份故障记录取独立对象标识和现场故障清单摘要。三次删除分别绑定原 UID、操作时间、独立核验时间和 VM 与根盘配对。Preserved 对 Shared、Borrowed、Retained 的稳定标识、归属和配置按同一规则排序序列化后各取前后摘要，空集合也要实际盘点 |

在可信复核机仓库根目录运行，变量为仓库外受保护文件的绝对路径。

```sh
CAPZ_CLOUD_SMOKE="${CLOUD_RECORD:?}" CAPZ_MANAGEMENT_EVIDENCE="${MANAGEMENT_REPORT:?}" \
  go test -count=1 -v -run '^TestCloudEvidence$' ./test/e2e/cloud
```

仅接受现场测试明确 PASS 且独立复核原始审计一致。跳过、缺少任一隔离轮次或仅运行合成测试都不得签收。文件检查验证记录的一致性，不能证明采集端真实性或审计完整性。
