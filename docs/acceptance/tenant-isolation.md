# 租户与引导材料验收

在每个候选平台隔离两个业务域。记录管理集群的 kube-system UID、批准索引和两个项目的受限主体、命名空间、Cluster UID。控制面和工作节点逐一登记。为各主体和机器分别生成一次性无权能标记。将独立的目标清单固定为只读，再开始故障注入。标记、账号、原始接口输出和日志均留在现场。仅向检查器传入按字段域分隔、使用现场密钥计算的 64 位小写十六进制 HMAC-SHA256 标识，批准索引使用原始 SHA-256。

1. 按[管理面隔离规则](../../test/security/tenant/README.md)用两个受限主体分别对本域和对方执行读取、写入、下载。每次用独立审计 ID 关联时间、主体、对象和返回码，复查写入前后业务状态，排除纯心跳和资源版本变化。本域下载用返回的客户端验证业务身份与管理面拒绝。跨域必须为 403，无响应数据、落盘凭据或资源副作用。
2. 每台机器按 IP 已有、消费待定、NodeRef 与 providerID 已核对且取得独立消费回执、移除失败、重试、双侧不可读、重启顺序采集。延迟期间确认两侧仍可读且没有撤除。首次撤除在网关送达平台前注入一次失败，核对可见的失败原因后撤销故障。管理 API 观察不能有提前成功。以创建和清理流水统计实际投递一次、两次撤除尝试，检查邻机和原 Secret 的 UID、版本均不变。若需要维护停启，先独立批准并验证，之后再额外重启一次。原始来宾路径均需复查，用同一有效读取授权并作阳性对照，超时或拒绝不能作为空值。每次重新验证实例和节点身份，排除重复加入。
3. 以受控阳性样本确认扫描器能逐个检出全部标记，再分别核对盘与镜像、状态、事件、管理及来宾与平台原生日志、任务和审计。含轮转记录及连续 Base64 三偏移，保留采集范围和权限证据。任何命中、观测缺口或未回收资源均阻止验收。

按 [campaign](../../test/e2e/security/tenant_boundary_test.go) 与 [retention](../../test/e2e/security/bootstrap_retention_test.go) 的 Go 字段名生成两个私有 JSON 数组，平台顺序相同。前者的 Target 按独立清单逐项核对，Subjects 和 Machines 同序，时间采用 UTC RFC3339Nano。Scans 的 PositiveControls 计数按命中的不同标记数统计，Matches 显式填写，零记录不通过。原始任务、重启、隔离和回收记录须另行人工复核。

```sh
go test -race -count=1 -run '^Test(TenantBoundary|BootstrapRetention|ReusedEvidence)$' ./test/e2e/security
CAPZ_SECURITY_TARGET="$D/targets.json" CAPZ_SECURITY_EVIDENCE="$D/reports.json" \
  go test -count=1 -v -run '^TestSecurityEvidence$' ./test/e2e/security
```

两个目标固定 Access 为 Gateway，Method 为 StopStart。Waiting 在获得地址之后、消费之前记录，双侧仍为 Present，尚无节点绑定。Before 在消费后复核身份。Hot 记录重试移除标签后的平台 Absent 和来宾 Present，停启后 After 和额外重启后 Restart 均为双侧 Absent。三次启动 ID 必须不同。不同平台之间禁止复用主体、标记、机器、审计和扫描记录标识。

第一条仅使用合成数据。第二条须看到现场用例 PASS，仅当两个环境变量都未设置时才跳过。空值或只设置一项会失败，跳过结果不计入验收。
