# 创建中取消与中断回收

仅在两个已批准的独占测试项目内执行。使用 [候选制品](candidate.md)和[受保护绑定与平台审计](submission-recovery.md)，按 Cloud、ZSvirt 顺序各取一组实测。外部入口由网络管理员提供，只有本次创建的单个成员允许摘除。保留平台权限、租户、数据盘、回收策略和计费核验原件。任何归属不明、时间不可比、拒绝原因不明或证据缺失均暂停写入。禁止强制删除、Expunge、移除终结器或改写声明以绕开保护。

## 取证顺序

1. 创建前冻结隔离项目和管理身份。锁住网关转发，按原 Machine 的认领日志登记目标。按同名异主保护机、不可变用户数据样本、借用前端、网络与镜像的只读基线核对实际归属。封存每端预登记，独立计算合并目标的 SHA-256。审批仅针对专属根盘、Delay 策略和预登记成员。
2. 在平台回执确认受理后拦住响应，正常提交 Cluster 删除请求，复读删除时间戳、终结器和未决写入。延迟解除后回查原 UUID、项目、Machine UID、原始标记和专属根盘。核对已登记的自建成员。撤销授权，验证原会话失效和管理面阻塞。先在另一个测试项目按其自身授权验证新会话能读取本域对象，再对原连接 Secret 以 UID 和版本保护切入该项目的凭据，必须实测原目标拒绝。以同作用域新凭据恢复，确认主体和原绑定不变。超时本身不能证明拒绝。
3. 在自建成员摘除后中断控制器。新 Pod 必须先复查成员已不存在。完成原通道撤除、隔离、凭据及集群信任撤回后，允许按原认领退役。平台受理销毁后再中断一次，保留请求和原始 Job，确认新 Pod 先查询库存才推进终结。分别核对 VM Destroyed、专属根盘 Deleted、保留物无变化。独立回收临时保护机和测试样本，记录去向。回收站仍可能占空间或计费。

## 私有输入

以 [Go 定义](../../test/e2e/faults/cancel_reclaim_test.go) 为准。两个 JSON 均使用 Schema `capz-cancel/v1`，拒绝未知字段和重复键。只在受控机使用私有普通文件。禁止原文凭据、引导材料、客户数据和原始日志。所有摘要为 64 位小写十六进制，凭据版本仅对 Secret UID 与资源版本计算指纹。

- 目标含 CandidateSHA256、Targets。Environment 与 Original 沿用 10.1 结构，Scenario 固定 Cancel。Before 记录数据与归属的分域指纹、前端不含授权成员的固定配置、网络与镜像指纹以及停机保护机 Peer。另绑定错误项目、账号、原 Secret UID、独有成员指纹和受信审批方预计算的 DestroyJob。成员指纹绑定已有的监听器、集群、Machine 和 VM，待分配后另核实实际地址和网卡。销毁任务按对应 SDK 或网关映射预登记。禁止从事后结果反推目标。
- 报告含 TargetSHA256、Results。Recovered、After 与预登记逐项核对。原始、错误和轮转版本各不相同。Late 和 Cleanup 关联相同 VM 与根盘。记录 Delay 策略原件摘要及实际计费分类 RetainedBillable、RetainedUnbilled 或 NoBillingService。最后一类需要平台确无计费服务的证据。
- Revoked、Foreign、Restored 分别保留原账号旧会话返回 401 或 403、错误项目主体对原目标返回 403、新会话原主体对原目标读取返回 200 的证据。仅按授权范围执行只读核验，分别绑定 Account、Actor、Version、HTTP 及分域的 Session、Audit 指纹。会话指纹使用现场独立密钥做 HMAC，禁止保存会话材料。三个时刻与相应检查点逐一核对，管理状态不能替代这些证据。
- Events 按 cancelSteps 的顺序提取关键观察。每项含 UTC RFC3339Nano 时间、当前控制器的 Pod UID 和独立事件记录的 SourceDigest。两次恢复都必须是新 Pod。仅两个权限阻塞事件填 Reason，另保留网关会话和授权拒绝证据。Recycled 时间取实际确认时刻。平台事件重复投递可保留多份，不能折叠真实调用。
- Gateway 与 Platform 分别由网关流水和原生审计计算，摘除计数另从入口操作与独立成员账本交叉核实。各恰好一次创建、摘除、销毁。重复创建、无权写入、异主写入、彻底清除和未解释增量显式为零。JobUUID 绑定原创建意图，RetireID 由原意图派生，DestroyJob 为双方一致的独立销毁任务。逐项复查终结器、撤除、专属盘及信任失效证明。检查器只校验输入的一致性，复核人须对照独立来源和原件。

```sh
go test -race -count=1 ./test/e2e/faults -run '^TestCancelProtocol$'
CAPZ_CANCEL_TARGET="$TARGET" CAPZ_CANCEL_TARGET_SHA256="$PIN" \
CAPZ_CANCEL_EVIDENCE="$EVIDENCE" CAPZ_CANCEL_INDEX="$INDEX" \
CAPZ_CANCEL_INDEX_SHA256="$APPROVED_INDEX_SHA" \
go test -count=1 -v ./test/e2e/faults -run '^TestCancelEvidence$'
```

第一条只运行合成回归。第二条须看到现场用例 PASS。全部变量缺省时现场用例跳过，部分提供或空值均失败。
