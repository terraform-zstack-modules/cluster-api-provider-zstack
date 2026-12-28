# Cloud 候选版三轮离线验收

本流程复核已完成的现场操作，离线回放不会创建资源。Cloud 和 ZSvirt 各用独立目录、计划、轮次链和审批。既有双端专项的原始文件可在两端分别保留只读副本。某端没有连续三轮就标记该端未验证，另一端已封存的结果可单独复核。两端同一候选均通过后才可声明双端支持。入口切换只证明受托成员切换，不证明三控制面高可用。

## 1. 预登记并封存原始输入

在获批的隔离项目内使用独立取证账号。目录权限 0700，文件 0600，禁止符号链接。原始数据保存在受控加密存储，禁止将凭据、用户数据、原始日志、现场地址或敏感标记写入报告或仓库。以下文件均为 JSON。除候选清单原有的 `sha256:` 前缀摘要外，摘要使用原始文件字节的 64 位小写 SHA-256。时间用 UTC RFC3339，耗时用整数纳秒。

* 从 1.7 原样复制批准的 `index.json`、`edge-cloud.json`、`edge-zsvirt.json`。更换候选制品必须重新登记。复核平台发行版、SDK、模板、Calico、管理盘与节点盘摘要、节点镜像映射及双角色核验。当前组合要求 EdgeKVM，保留原始 bootID、namespaceUID 与 captureDigest。
* 按 [enrollment 和 seal](../../test/internal/campaign/campaign.go) 写入 `plan.json`。Schema 为 `capz-airgap/v1`。Target 绑定 CandidateSHA256、Platform、ServerVersion、SDK、Template、Manager、Node、ImageID、ConnectionID、Namespace、Project、NetworkID、AccountUUID、NetworkType、Channel。Cloud 取 `cloud`、`v0.0.10`、`L3BasicNetwork`、`UserData`。Template、Manager、Node、CNI 沿用清单带前缀值。ManagerBytes、NodeBytes 取实际文件长度。Preload 是预载清单原始摘要，Networks 为按固定顺序批准的必要内网 CIDR。SecurityManagement 用 10.4 独立登记的管理身份摘要。Listener 取 4.7 的 Target、Owner、Client、Old、New 指纹。
* 双端专项分别提供 `submission`、`cancel`、`security` 的 `.target.json` 和 `.evidence.json`，以及 `fleet/{cloud,zsvirt}.{target,evidence}.json`。保持 10.1、10.3、10.4、10.5 的原始协议、顺序和字节。10.5 的 ScopeA 对应本端获批项目，Site.Edge 与本端 1.7 记录一致。缺产品逐次硬限签认时保留 NotSigned，禁止放行。
* `cutover.json` 包含同一 Target 和 Events。保留 4.7 命令原始事件，从 listening、挂旧、加新、退旧到清空并保留外部入口。可附 inspect。用同一固定客户端、CA 和凭据核对地址、归属及双端后端身份。保留全部 Samples 和 Gaps，按上一成功样本开始至恢复样本结束复算中断上界。历史切换若无法独立证明同一候选和入口，应重测。
* `diagnostics.json` 包含同一 Target、Cases 和 Image。在三轮之外单独演练。Cases 按[诊断结构](../../test/internal/campaign/endpoint.go)保留 Network、Bootstrap、Authorization、Identity 四类 UID、Generation、当代 Ready=False、Blocker 和 SourceDigest。清空 Message。对网关只读响应做故障注入时记录投影与真实读取的差异，并在恢复前禁止业务写入。
* Image 按[镜像专项结构](../../test/internal/campaign/image.go)记录独立 SourceDigest 和同一 1+1 集群 CoreDNS 的 Before、Blocked、Recovered。仅在专用测试集群执行，固定原 Deployment UID 与资源版本，用 maxUnavailable=0、maxSurge=1 和 Never 尝试本地不存在的 `registry.invalid/capz-<32位小写十六进制>:missing`。保留原有可用副本及服务端点，核对新 ReplicaSet 和 Pod 的控制器归属、Ready=False 与 ErrImageNeverPull。每阶段以 At、Done 包围实际读取的完整 WorkloadReport。检查中间阶段唯一阻塞为 DNSImageUnavailable 及对应恢复提示。按 UID 和资源版本恢复原 spec，复核新代次可用、端点及阻塞消失，异常时优先恢复并保留失败证据。原始日志、模板和变更回执留在受控环境。
* 审批人独立锁定计划、候选清单、10.1 与 10.3 目标摘要，另对照原始库存核准 10.4、10.5 预登记目标及入口、诊断来源。签认与只追加台账独立于测试账号保管。摘要可检测字节变更，其真实性依赖独立取证和审批。

## 2. 每次尝试单独建档

目录从 `rounds/000001/` 顺序增加。按 [attempt 和 round](../../test/internal/campaign/rounds.go) 写 `record.json`，保留 Number、Target、Previous、唯一 UUID ID、From、Until、SourceDigest 和 Outcome。Previous 首次取计划摘要，其后取上一份 record.json 摘要。每次收尾立刻将编号、摘要及对应原始证据追加到外部台账。禁止原地覆盖或删掉失败记录。重试的 RetryFor 必须指向紧邻的失败或阻塞 ID。

1. 从批准的两份制品新建干净实例。核验 DHCP、Userdata、实际缓存与预载清单差异、拉取来源及防火墙正反控制。记录 Offline.Services、Networks、CacheBase、Firewall、PullAudit、SSHAudit，BlockedProbes 必须为正。公网成功拉取、额外缓存、必需公网依赖、人工 SSH 初始化、外部 CCM、额外容忍均明确计零。
2. 采集独立管理实例、克隆、命名空间与两次启动标识。重启后 namespace UID 必须保持，BootID 须更新。记录两类制品长度及导入耗时、管理冷启动至就绪期间的 CPU、内存、磁盘峰值、管理健康与引导来源摘要。业务 1+2 记录提交、API 与 CNI 就绪时间。Access 需授权 200、越权 403 且业务内容零字节。EndpointSHA256 采用 9.5 的完整 API URL 摘要，CertSHA256 每轮独立。
3. 复用 [9.5 现场流程](../../test/workload/scale/README.md)，本轮目录保留独立预登记的 `scale.target.json` 和采集的 `scale.evidence.json`。校验 2→3→1、PDB 拒绝及恢复、跨节点三路径、缩容后的 SingleWorker 实测。正常删除后核对全部四台机器与根盘 Destroyed、Deleted，记录 Delay 审计、集群与探针余量，Frontend、Network、Image、Data 四类保留库存摘要须与基线一致。禁止 Expunge。

成功记录 Outcome 为 Passed 并填写 Record。Failed 或 Blocked 留空 Record，Failure 选 Isolation、Boot、Access、Delivery、Scale、Cleanup、Infrastructure。FailedClosure 必须提供核验时间 VerifiedAt、清理 Audit 摘要和显式零值 Pending、Unexplained。原始失败日志和已取得的阶段指标保存在 SourceDigest 绑定的受控档案中。失败或阻塞后重新累计连续三轮。未收尾不能进入放行流程。

## 3. 离线回放与复核

使用已审核的仓库版本、预装 Go 工具链与依赖。先执行 `go test -count=1 ./test/internal/campaign`，合成验证仅检查判据。下列变量从外部审批及只追加台账读取，其中 COUNT 和 HEAD 分别为最后编号和最后 record.json 摘要。由独立审核人在固定只读输入快照上运行回放，根目录仅允许新增回执。

```sh
python3 -B test/internal/campaign/replay.py "$DIR" \
  --plan "$PLAN" --index "$INDEX" --submission "$SUBMISSION" --cancel "$CANCEL" \
  --count "$COUNT" --head "$HEAD"
```

脚本只执行固定专项与每个成功轮次的 9.5 验证命令。缺包、缺用例、跳过、失败或文件变化均拒绝。成功仅新增一次 `replay.json`。独立核对测试代码、输入摘要、回执和台账后由审核人封存回执摘要 REPLAY。不得直接信任被验方提供的回执及其自报摘要。补测时保留原档与原签认，在新的受控快照中带入全部已封存轮次并继续追加。

```sh
CAPZ_CLOUD_AIRGAP_DIR="$DIR" CAPZ_CLOUD_AIRGAP_PLAN_SHA256="$PLAN" \
CAPZ_CLOUD_AIRGAP_REPLAY_SHA256="$REPLAY" \
go test -count=1 -v -run '^TestCloudAirgapEvidence$' ./test/e2e/cloud
```

仅指定测试明确通过才采信汇总。它包含候选组合、两类制品长度、轮次、各轮结果、耗时、启动峰值和资源对账摘要。失败轮次的空缺指标不计作成功测量。未传环境变量的跳过、合成测试通过和缺少对应专项的准备记录都不能作为真实验收。

## 4. v0.2.0 候选实测边界

Cloud 5.5.22.430 的第 1 至 3 轮均通过。每轮从冷启动验证到业务删除，4 台业务虚机和 4 块根盘均核对到 Destroyed 和 Deleted。曾观察到被防火墙拒绝的公网访问尝试，未发现成功的公网拉取或必需公网依赖。

三轮共 6 次扩缩容均遇到 `ResizeOutcomeUnknown`。每次只提交一次，随后两次独立读取原池，核实集群和池 UID、目标副本数、资源版本变化和 generation 增加 1。使用方须保留请求前的状态和回执。读回不一致时暂停，禁止盲目重试。

第 1 轮停启后的两次清理观测、第 3 轮一次移除前观测在控制器确认前到期。保留旧证据并重新实测同一机器，未延长有效期。移除前先查认领、网关、平台审计和原始标签。第 3 轮还在原管理实例上恢复了一次控制台提示检查。各次均沿用原实例和原提交，未重复维护或手工初始化节点。
