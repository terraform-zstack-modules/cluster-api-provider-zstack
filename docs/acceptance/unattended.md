# v0.3 无人值守交付台账

适用格式为 `capz-unattended/v1`。使用 [unattended](../../test/internal/unattended/ledger.go) 记录预授权后的正常旅程。[v0.2 campaign](../../test/internal/campaign/campaign.go) 的固定档案继续独立回放。合成样例不能计入现场轮次。

## 站点授权范围

按[站点部署说明](../../config/automation/README.md)配置独立的提交、扩缩、许可签发和地址观察身份。使用受保护的原始创建记录、Machine 和 Node UID、VM UUID、ProviderID、当前 BootID 及新鲜 Lease 核对节点。按原业务 API 的 Pod 身份发起单次挑战。引导清理必须同时核对平台原副本、来宾原通道、凭据撤销和原控制器签收。

本版检查 CAPZ 管理器和 Gateway 自有输出、登录与逐次注销。独立逐机公钥登记、平台全量会话以及平台和计算节点内部日志取证留待后续版本。计算节点无需安装新 Agent。下文的无登录审计针对本次交付是否有人工介入，必须由独立来源提供。

## 冻结与保管

1. 安全管理员先在站点配置项目权限、网络与地址池、身份与策略、签收物料、受信业务 API 与节点观测通道、维护窗口、日志和可信时钟。禁止为待建机器或集群预填凭据、回执或观测。独立审核人按平台冻结 Plan，锁定 SiteUID、连接、项目、服务端与 SDK 版本、Kubernetes 版本、入口模式、候选索引、管理盘、节点盘与模板摘要、时间窗及三类实际主体指纹。固定操作表使用 [Allowed()](../../test/internal/unattended/journey.go)，不可按结果补充。站点主体映射必须独立核验登录身份和真实权限，不能照抄待测控制器输出。
2. 初始化 `ledger := unattended.Ledger{Plan: plan}`，独立保存 `ledger.Checkpoint()`。按真实顺序记录每次尝试。每轮先冻结 Attempt 中除 Sources 外的输入，计算 `unattended.SummaryDigest(attempt)`。为七种来源分别制作 Capture，包含批准的计划摘要、平台、SiteUID、尝试 ID、Kind、Summary 和该来源原件的 OriginDigest。用 `unattended.Digest(raw)` 对归档的 Capture 原始 JSON 字节计算摘要并加入 Sources。原件应由独立审计系统签收，台账仅含脱敏数据。
3. 调用 `next, err := ledger.Append(previous, attempt)`。核对旧检查点，持久化整个台账与只增档案，并用独立存储的比较交换保存 next，冲突时读回原件。检查点包含计划摘要、末项摘要和总轮数。每条记录绑定序号、前项及失败后的 RetryFor。禁止从待审台账自行重算期望检查点。追加只记录事实，不代表已签收。

使用 Go 类型的 JSON 字段名，时间用带 Z 的 RFC 3339 UTC。摘要统一为 sha256 前缀、冒号及 64 位小写十六进制。Kubernetes UID、管理启动和克隆身份为带连字符的小写 UUID，平台 UUID 和创建操作 ID 为 32 位小写十六进制，均不可为零。台账与每份来源文件各限 16 MiB，最多 128 轮。拒绝未知和重复字段、原始令牌、引导正文及平台响应。回放器只按摘要向 Archive 回调取数据，调用方应限制为独立授权的私有只读文件或对象库，先核实大小、权限和归属。

## 正常轮边界与操作

每轮独立冷启管理实例。Clock 记录平台时钟、管理时钟、独立校时方、该轮独立同步记录摘要和 Comparable 结论。校时与所有审计区间必须覆盖 Cold 至 Until。起始事件 ColdStart 取管理实例 UID，提交前仅允许该实例的 BaselineRead 库存复核。From 等于用户 Submit 时间，Until 等于派生权限撤销后最终 Reconciled 和库存 VerifiedAt 时间。

| 流 | 验收约束 |
|---|---|
| Management | 用户只能提交一次 1+2 申请、只读查询、改至 3 个工作节点、改至 1 个工作节点、删除。控制器执行登记和独立入口准备。状态可见时间由独立观察者读取。 |
| Platform | 仅控制器按原 VM 操作。按当前 StopStart 组合记录创建、停机、开机、普通回收。读回未知回执时可重复 Recheck，不能重发写操作。 |
| Gateway | 自动授权和撤权、用户受控访问以及第二租户访问被拒的独立确认。 |
| Workload | 自动安装 CNI、逐机验证两侧不可读、确认 1+2、1+3 和缩容后 SingleWorker。 |
| Network | 由独立观察者确认 PodIP、ClusterIP 和 DNS 三条跨节点路径，禁止额外容忍。 |
| Login | 必须提交完整的无登录审计。人工 SSH、控制台补救或无审计都拒绝。 |
| Inventory | 冷启动、基线复核与全部回收后的最终对账。 |

平台动作的 At 是平台完成时刻。保持原写操作与回执一一关联，额外重发、撤销或人工写入均须作为独立事件纳入，禁止去重后上传。数据源不得将管理员冒充为自动化主体。事件按独立采集器 Position 从 1 连续编号，源内 Cursor 从 Before 后一项连续至 After。零事件也须给出两个相等的显式水位和空 Events 数组。源内水位、跨源序列、时间和权限逐条校验。只读 Query、Recheck 与 Visible 可重复。

申请生命周期动作以 RequestUID 为 Target。逐机动作和 Visible 按 VM UUID 关联。成员顺序为控制面、初始两名工作节点、扩容工作节点。每台保留 Machine、Node、VM、根盘与原创建 ID。回收 ID 由原创建操作派生。缩容阶段回收两名工作节点，其余两台在删除后回收。Recovery 记录 Delay、四对 Destroyed 与 Deleted、保留库存前后摘要及独立回收审计。待处理、未解释残留、Expunge、公网拉取成功、必需公网依赖、额外缓存与容忍必须显式为零。

## 独立回放

`unattended.Verify(run, platform)` 校验单端。输入 Run 包含完整 Ledger 字节、独立 Checkpoint 和归档读取回调。正常轮只接受 Normal，预演和异常专项另行归档。人工介入、漏审或失败应保留为 Failed 或 Blocked，给出分类、现有源文件、实际已创建成员和已核实回收结果。失败清零连续计数，仍须随后连续三轮通过。未能覆盖的来源只能按 MissingAudit 归档为失败。台账保留各轮时长、失败、回收数量及审计关联。

平台完成与首次管理可见通过相同操作 ID 配对，复用 [delivery.Summarize](../../internal/delivery/status_metrics.go)。任一正常动作缺证、不可比、乱序或超过 60 秒均拒绝。每端末尾连续成功段至少 20 个样本，按升序第 ⌈0.95 × 样本数⌉ 个求 p95，同时报告最大值。冷启动至申请与交付总时长另列。

`unattended.VerifyPair(cloudRun, zsvirtRun)` 要求双端独立并使用同一候选、版本和公共制品。站点、连接、原始来源、时钟和回收记录必须独立。身份去连字符后跨类型比对，不能把一端的请求 UID 改写为另一端的根盘 UUID。单端成功不能签收两端。回放校验归档内部一致性。原件真实性、站点隔离、日志完整性和专项演练仍需独立复核。

在隔离构建机运行 `go test -count=1 ./test/internal/unattended ./test/internal/campaign`。合成回归包含删改历史、跨端换证、人工补救、超限一纳秒、失败后重试及回收缺失。此命令不会创建现场资源。
