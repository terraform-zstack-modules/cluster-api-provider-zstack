# 创建回执丢失与身份恢复

每个候选包在 Cloud 和 ZSvirt 的独占测试管理面各运行一次。本方法只覆盖已审批的独立网关、单控制面与两个工作节点，不能外推到原生直连。检查器只读取脱敏材料，无平台写权限。未执行两端实测时，合成通过不代表候选通过。

## 取证和故障窗口

1. 核实管理包、镜像、项目、网关隔离和日志保护证据，确认管理器只服务本次集群。独立审核人预先锁定候选摘要、两端环境和槽序。仅在首次只读查询阶段排队，按控制面、工作机、工作机串行放行。每槽先保存平台全项目只读基线。在转发前独立读取已认领日志和原始绑定，对照请求、Machine 控制链、连接与作用域，把本槽目标和控制器 Pod UID 写入不可覆盖的记录。未通过时终止本轮，不重发 POST。
2. 在网关和平台入口按原请求 ID、目标、主体和时间分别核对接收次数。保留完整审计及脱敏时间线，按下表执行。控制器重启只针对独占环境中的单副本管理器，核实 Deployment UID，带资源版本前置条件暂停和恢复。失去联系时优先恢复原部署，再独立回查原操作。不得重建 Machine、篡改真实归属、删除绑定、日志或引导 Secret。
3. 每次解除故障后等待唯一受管匹配，核对新鲜的同代 Ready 条件、原 VM、Machine、绑定和创建日志，复读清单并关闭本槽。三台原机连同根盘交接到当前候选集群，记录后续回收责任。独立保护机由原所有者按原 VM、标记、专属根盘执行普通 Delay 回收并复读。任何审批、审计或归属不确定时停止写入，保留失败现场。不得用强删或补填计数消除失败。

| 槽 | 受理后的必经事件 | 操作与真实证据 |
| --- | --- | --- |
| Loss | Lost | 平台已接受且返回匹配的 Job 后丢弃回执，控制器不重启。 |
| Restart | Delivered → TaskObserved → Paused → StatusCleared → Stopped → Restarted → Resumed | 正常返回，冻结后续读取。管理侧先观察匹配的 taskID，暂停单台机器的协调。在准入服务仍运行时，使用已授权的控制器身份，以 UID 和资源版本保护的 status 子资源补丁清空观察值。回读 status 和任务均缺失，核对声明和绑定未变。停控制器并启动新 Pod，复读目标仍暂停且无观察状态，再撤销暂停并放行。若先前停控制器导致同驻准入拒绝写入，保留失败记录，并在 Delivered 后追加一次 EarlierRestarted，核实旧 Pod 确实替换且 Job 仍在。此次失败不能代替完整演练。 |
| LossRestart | Lost → Restarted → Empty → Empty → Waiting → Foreign → Blocked → Restored | 受理后丢回执并重启。两次不同请求对原 UUID 返回空集，观察等待。将同名异主保护机的真实标记仅投影到目标的只读响应，保留独立原始读取和注入层记录。看到阻塞告警后撤销投影。 |

每槽在表中事件前必须有 Claimed、Create、Accepted，在表后必须有 Unique、Confirmed。Accepted 要求平台动作审计和 202 Job 地址均指向本次 CreateID。Unique 需要原生观察和网关对同一原 UUID 唯一返回，并独立比对受保护标签。对重复轮询保留完整记录，导出关键事件时选择与状态变化对应的观察；禁止折叠写入、隐藏异常或用日志匹配行数代替请求次数。每端取证使用同一可靠时钟，事件按实际记录时间严格递增。控制面健康和工作节点加入由后续验收独立核实。

## 文件契约

字段大小写以 [Go 类型](../../test/e2e/faults/submission_fixtures.go) 为准。两份 JSON 的 Schema 均为 `capz-submission/v1`，使用 UTC RFC3339 纳秒时间、32 位小写平台 ID、带连字符的 Kubernetes UID、无前缀的 64 位小写 SHA-256。禁止原始请求、凭据、IP、标签正文、日志和自由文本。原始资料仅在受控环境独立留存。

- 受信 target 的 CandidateSHA256 指向独立批准的候选清单原始字节。Targets 严格按 cloud、zsvirt 排列。Environment 含 Scope（Platform、Namespace、ConnectionID、Project）、ServerVersion、AccountUUID、ManagementUID、ClusterUID 和 ActorUUID。Slots 按表顺序汇集各自写前封存的 intent，BindingSHA256 和 JournalSHA256 对两个原始注解值分别计算。Guard 来自第三槽转发前的独立保护机登记，要求同项目、同名、不同所有者、不同 VM 和根盘，无业务授权。最终目标由审核人从这些预登记记录汇总并在独立通道提供文件摘要，不得从结果反推。
- evidence 的 TargetSHA256 绑定 target 原始字节。Results 每端带独立实读 Environment、三项 Cases 和保护机 Cleanup。每槽 Original、Recovered 分别从受保护的管理记录读取。JobUUID 和 ActorUUID 来自平台动作审计，StatusVMUUID、ProviderID 和 Condition 来自恢复观察。Gateway 和 Platform 分别提供 Create、Claim、Destroy、Other 四项明确非负计数。在每槽 Before 到 After 的观察窗，纳入隔离目标、同名对象及关联意图的全部实例和归属写入，包括拒绝的重复请求。只允许最初的一次 Create。生命周期外的独立维护操作安排在窗外。
- Before 和 After 包含 At 和 Instances。由完整项目账本提取本轮集群、保护对象及所有名称、属主、请求或 UUID 关联项；另审全项目增量，发现无法解释的变化即停止。依次应为 0→1、1→2、3→4，空清单必须为数组。每项记录 VMUUID、RootUUID、AccountUUID、Name、OwnerUID 和 State。保护机回收在最后 After 之后，Cleanup 绑定 At、VMUUID、RootUUID、OwnerUID，要求 VMState 为 Destroyed、RootState 为 Deleted。
- Events 各项含 Kind、At、VMUUID、CreateID。Claimed、EarlierRestarted、TaskObserved、Paused、Restarted、Resumed、Waiting、Blocked、Confirmed、EarlierRestarted、Paused、Resumed 附 PodUID，TaskObserved 另附 TaskID。Foreign 附 SourceVMUUID。StatusCleared、Waiting、Blocked 的 Condition 依次为 NoStatusOrTask、ProvisioningUncertain、ProvisioningBlocked。其余可选字段留空。观测时间、Pod UID 和前后清单必须来自真实独立来源。

## 运行

仅在受控验证主机提供通过 1.7 独立校验的候选索引及其批准摘要、与索引同目录的 edge-<平台>.json 现场记录（EdgeKVM 模式），以及权限 0400 或 0600 的普通文件以及独立摘要。校验器不能证明采集源可信，独立审核人须同时检查预登记封存、实际请求审计和留存原件。

```sh
CAPZ_SUBMISSION_TARGET="$TARGET" CAPZ_SUBMISSION_TARGET_SHA256="$PIN" \
CAPZ_SUBMISSION_INDEX="$INDEX" CAPZ_SUBMISSION_INDEX_SHA256="$APPROVED_INDEX_SHA" \
CAPZ_SUBMISSION_EVIDENCE="$EVIDENCE" \
go test -count=1 -v ./test/e2e/faults -run '^TestSubmissionEvidence$'
```

必须看到现场用例 PASS 且无跳过。五个变量均缺时只跳过现场入口，提供部分变量或空变量均失败。离线回归使用 `go test -count=1 ./test/e2e/faults -run '^TestSubmission(Protocol|EarlierRestart|Faults|Scope|Approval|Index)$'`，包括合成标识拒绝、错批次、缺失任务、不可见重试、冲突、误认、重复写入和残留反例。
