# 双集群隔离与进度延迟验收

每个平台单独安排同一管理 VM 和两套同时活动的 1+2 集群，预留第七台业务 VM 及根盘容量。管理面 2 vCPU、2–4 GiB 是首次试测建议。按现场实际配置记录峰值，本次结果不外推到生产规模。v0.2 同时要求每端至少 20 个有效动作、p95 ≤60 秒、每个正常动作均 ≤60 秒。两端使用同一份逐次硬限批准原件。

## 采集与核验

1. 现场操作员独立登记连接、管理身份、两个 Cluster UID、动作采集区间与最大采样间隔。用两端已批准的离线组合建群。开始扩缩前以管理 API、平台账号归属、原始受管标签和 Node providerID 交叉核对初始清单，冻结目标。两端分别保留配置、声明、平台审计和时钟同步记录。
2. 持续采集管理 VM 与队列指标，启动完整写操作审计。在两个集群就绪后，只向 A 的工作池提交 2→3→1。每次收敛后用独立客户端对 A、B 做服务探测并重新读取真实清单。A 缩到 1 时按[扩缩验收](../../test/workload/scale/README.md)保留降级说明。审计要包含短时变化和随后撤销的写入。完成后核对存量、回收本轮资源，保留普通回收结果。
3. 在受控验收机上执行下列命令。只把各端结果、峰值和异常样本指纹带出受保护目录。保留原始证据及可信目标的独立审批记录，禁止把凭据、原始平台响应、用户数据或租户声明作为核验输入。

```sh
go test -count=1 ./test/e2e/capacity
CAPZ_FLEET_DIR="$PRIVATE_RUN" go test -v -count=1 ./test/e2e/capacity -run '^TestFleetEvidence$'
```

第一条在环境变量未设置时只运行合成回归，现场测试跳过。第二条必须看到 cloud 和 zsvirt 两个子测试通过。核验器仅对输入做一致性检查，不登录或更改平台。采集端需独立保证清单完整、时间可比、声明与实机一致，审核人应复查审计起止水位、分页和连续性。成功读到文件不能证明采集过程真实。

## 受信文件

在 `CAPZ_FLEET_DIR` 以 `cloud`、`zsvirt` 各存放一份 `.target.json` 和一份 `.evidence.json`，例如 `cloud.target.json`。字段大小写与 [fleet_test.go](../../test/e2e/capacity/fleet_test.go) 和 [latency_samples_test.go](../../test/e2e/capacity/latency_samples_test.go) 的 Go 类型一致。输入限不超过 16 MiB 的私有普通文件，权限为 0400 或 0600。未知和重复字段均拒绝。时间统一使用 RFC 3339 UTC，保留实际精度。Kubernetes UID 为带连字符的小写 UUID，平台 UUID 和创建 ID 为 32 位小写十六进制。回收操作 ID 由 vm.RetireOperation 从创建 ID 派生，保留 retire- 前缀，不使用 SDK Job UUID 代替。

| 输入 | 来源和约束 |
| --- | --- |
| 目标与证据共有的 `Site` | `CandidateDigest, Edge, A, B, ScopeA, ScopeB, VCPU, MemoryBytes, DiskBytes`。CandidateDigest 为独立批准的候选索引摘要，A、B 取业务 Cluster UID。两端共用候选索引、管理盘和管理包。 |
| Edge | 使用 [候选版](../../test/release/candidate/README.md) 的 EdgeKVM 原始记录，保留小写开头的 platform、connectionID、project、serverVersion、mode、sourceDigest、bundleDigest、state、bootID、namespaceUID、captureDigest。三个摘要字段和 CandidateDigest 均使用 sha256 前缀、冒号和 64 位小写十六进制数。由独立操作员复算现场文件摘要并对照原件。两端不得复用现场记录、管理身份、开机 ID 或连接。 |
| ScopeA、ScopeB | 各填 Namespace、ConnectionID、Project、AccountUUID、NetworkID、FrontendID、ListenerID、ReservationID、Host 和 Port。A 使用 Edge 的连接和项目，B 对照自身登记。两套独立入口各有固定 IPv4、前端、监听器和预留身份，端口均为 6443。 |
| 目标 | `InitialA, InitialB` 为独立冻结的成员数组。动作区间 `From, Until` 包含扩缩全过程，可覆盖同批已登记机器扩缩前后的其他真实动作。按观测计划预登记正整数 `MaxGapSeconds`。 |
| 成员 | `ClusterUID, MachineUID, NodeUID, VMUUID, RootUUID, Address, Role, CreateID`。记录 Running、Ready、归属核对通过的成员。Address 取节点内网 IPv4。Role 为 ControlPlane 或 Worker。忽略心跳和资源版本。 |
| 快照 | `Initial, Expanded, Final` 均含 `At, ManagerUID, BootID, ScopeA, ScopeB, WorkersA, WorkersB, A, B, ProbeA, ProbeB`。ManagerUID 和 BootID 分别取 Edge 的 namespaceUID 和 bootID。ScopeA、ScopeB 从当次授权和入口回读取得。Workers 为工作池期望值，A、B 为实际成员数组，Probe 为现场服务探测结果。 |
| 控制与审计 | `Up, Down` 为控制动作提交时刻，`AuditStart, AuditEnd` 覆盖三次快照。按完成时间列入 `Writes` 的字段为 `At, ClusterUID, VMUUID, OperationID, Kind`。仅允许新增一台 A Worker、普通回收两台 A Worker。归属、成员、网络或容量的额外写入原样保留，不能预先过滤。单独撤引导数据不计容量变更。 |
| 管理采样 | `Loads` 逐点提供 `At, ManagerUID, BootID, MilliCPU, MemoryBytes, DiskBytes, OOM, QueueNanos`。使用已用量、采样段内 OOM 次数和队列等待峰值，起止包围三次快照。显式记录实测零值，观测器缺失时禁止补零。 |
| 平台流水 | `Actions` 按原始操作 ID 记录 `ID, ClusterUID, VMUUID, Kind, Class, EnqueuedAt, StartedAt, CompletedAt, Comparable`。前两时刻分别为入队和开始处理。仅计已绑定业务机器的 Create、Retire。维护、启停、撤引导标签和轮询不属于新增样本。Class 取 Normal、Throttled、Fault。完成时刻缺失时不能证明写入发生在主窗口之前，拒绝缺乏依据的跨窗动作。 |
| 管理端观察 | `Notices` 独立记录 `ClusterUID, ID, MachineUID, Phase, VisibleAt, Comparable`。持续观察 ZStackMachine.status.operation，以管理 API 首次读到 Create 的 Confirmed 或 Retire 的 Recycled 为准。回收时在对象消失前保留观察记录。没有显示时保留平台动作并省略相应通知。两端时钟或关联依据不可靠时将 Comparable 置为 false。 |

为取得足够样本，可在隔离主窗口之前或之后另做多轮工作池扩缩。将这些轮次中未出现在 Expanded 的机器按成员结构写入 Additional。为每台保留受信创建绑定、实际清单和回收记录，提交同一侧完整的创建与回收配对，禁止跨越主窗口。历史轮次可复用已释放的地址，机器、节点、VM、根盘和创建 ID 不得复用。可在主窗口测量三个写动作，另用九组独立工作节点的创建和回收形成 18 项补充动作。不得为采样反复重启或重复投递。

## 管理面采样口径

每次采集核对管理集群 kube-system UID、唯一管理节点和启动 ID。保留采集起止时间与原始计数。用 kubelet 的 stats/summary 记录节点 CPU 使用量（纳核换算为毫核）、内存工作集和根文件系统已用字节。用 cAdvisor 的根控制组 container_oom_events_total 差值统计 OOM。Prometheus 文本行需读取标签集后的样本值，忽略可选的末尾时间戳。例如数值 0 后跟毫秒时间戳，仍表示计数为 0。

从 K3s 管理 API 的 metrics 逐队列读取 workqueue_queue_duration_seconds_sum 和对应 count。对相邻两次采样分别求每个队列新增的累计等待时间，取其中最大值并转为纳秒写入 QueueNanos。这个值可能包含多个排队项。报告时注明管理面队列范围及采样间隔，单动作排队时长另从平台流水计算。第一条用于建立基线。队列指标丢失、计数重置、节点重启或采集超时均需调查并保留缺口，禁止补零。

## 判据与限制

- 对比三次清单及期间操作。B 期望与实际容量、归属、机器、根盘、地址和服务保持不变。A 原控制平面与保留的工作节点保持身份。按初始稳定、扩容、扩后稳定、缩容四段输出 `Stages` 的起止和各项峰值及时间。队列等待另按每个动作开始时刻减入队时刻统计。OOM 事件和磁盘水位单独调查，本方法没有设定未经批准的容量阈值。
- 按平台、集群、操作 ID 关联。复用 `delivery.Summarize` 去重并取首次可见时刻，同一操作元数据不一致时拒绝。建群冷启动另记。每端只统计 Normal，限流和故障样本分组保留。不能用一轮扩缩的三个写动作重复通知凑足二十项。
- 对各端有效延迟升序排列，取第 ⌈0.95 × N⌉ 项。至少 20 项且 p95 ≤60 秒才达到分位目标。逐项列出 Over60、Missing 和 Incomparable，后两类即使另有 20 项有效配对也不签收。负延迟和平台完成早于出队均不可比。无入队依据、队列倒序或采样缺口则拒绝证据。
- 单次超限与 p95 分列。由独立审批方在目标中提供 `Rule.Mode`（固定为 EveryAction）及 `Rule.ApprovalSHA256`（审批原件的 64 位小写十六进制摘要）。复核人须另行比对批准原文、模式和摘要。程序只校验引用格式，不认证审批人。EveryAction 遇一次超限即失败，ReportOnly 只可复算历史数据，不能通过现场验收。补签时另存目标，核对除 Rule 外全部字段一致，并保留原始未签收记录和未改动的现场证据。无批准时逐次状态为 NotSigned，现场测试不会通过。
