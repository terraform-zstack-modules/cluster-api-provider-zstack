# Cloud 无人值守验收

## 前置条件

独立冻结候选索引和 [v0.3 审计计划](unattended.md)。仅使用该计划对应的 Cloud 项目、连接、独占网络和账号。站点须已通过双租户预演。管理盘和工作盘均从批准的只读原件冷启，默认拒绝公网出站，核实原授权的镜像、模板和工具版本。三轮不得复用运行中的管理实例、节点和身份。预演和故障专项另行归档。

## 真实执行

1. 独立记录端在首个请求前开启七类采集，校对平台、管理端与独立时钟并冻结检查点。清点保留资源，建立本轮管理实例和首启、复启、克隆身份的关联。记录端不能补建平台资源或代替控制器写状态。
2. 在计划时窗内调用 [site.Campaign.Run](../../test/internal/unattended/site/campaign.go)，传入外部检查点和不晚于计划结束的截止时间。记录端先用 `Reserve` 独占该检查点，随后由 `ColdStart` 为每轮提供全新管理实例和会话。[site.Normal](../../test/internal/unattended/site/access.go) 调用普通用户接口。传入普通租户的直连客户端、唯一名称和批准的 1+2 声明。该入口只创建申请、读取原件、两次带资源版本修改工作副本数，并按原 UID 和资源版本删除。若提交响应丢失，保留本轮结果，按原申请及审计只读核对，禁止自动重提。
3. 由独立的 Inspect 在各阶段核对同一申请和集群，确认初始 1+2 的 PodIP、ClusterIP、DNS。以原管理器 `Store.CurrentPublication` 校验发布，分别绑定两名用户的 `Reader.Download`。确认外租户被拒且无内容返回，再用所有者获取的短期凭据核实指定前端、CA 摘要、读者身份和原 kube-system UID。扩至 1+3 后业务可用，缩至 1+1 后明确降级，删除后原 VM 与对应根盘全部进入回收站且没有额外残留。各阶段同时核实真实的 CNI、节点消费、凭据撤销、双侧清理及会话退出。缺少独立证据时终止本轮，保留失败记录和清理结果。单凭申请状态不能确认交付或回收。

记录端用 `Capture` 保留每次尝试及独立回收凭据。驱动通过原 `Ledger.Append` 追加并回放，合格后用 `Commit` 原子推进检查点。失败轮次停止后续操作。若原始证据缺失、结果不明或未完成清理，保留待处理记录，禁止凭超时释放独占权或推断旧写者已隔离。最后连续三次正常通过才可计入同候选结果。故障专项另测取消、迟到、过期、PDB、控制器重启与双租户。在 CAPZ 管理器和 Gateway 的状态、事件、日志和审计中分别核验阳性对照及零泄露。重放拒绝、撤权、轮转和会话核销缺一不可。专项和备用恢复步骤均不计为正常轮。

### 启动与私有交换目录

在可信站点编译 [Cloud 入口](../../test/e2e/cloud/unattended/cmd/main.go)，使用受保护的只读二进制和独立审批给出的参数。审核程序与站点监督程序需要同时在线。命令不得由租户运行。

```sh
go build -mod=readonly -o "$BIN/cloud-journey" ./test/e2e/cloud/unattended/cmd
"$BIN/cloud-journey" -archive "$ARCHIVE" -exchange "$EXCHANGE" \
  -reader "$BIN/reader" -reader-digest "$APPROVED_READER" \
  -candidate "$CANDIDATE" -plan "$PLAN" -head "$HEAD" -count "$COUNT" -timeout "$WINDOW"
```

两个目录均必须是独立私有绝对路径，目录权限 0700，文件权限 0600。初始 `ARCHIVE/ledger.json` 只含批准的计划和空台账，初始外部 `EXCHANGE/checkpoint.json` 的 Count 为 0，Head 为空。审核方持有权威检查点。恢复时只能使用审核方独立保存的值。不得从待核台账生成启动参数。

交换目录按下列顺序交接。文件均使用临时文件落盘后原子发布。下表以 `ID` 表示当轮 UUID，`G` 表示申请 generation，`D` 为小写布尔删除标记。

| 顺序 | 写入方 | 文件与核验 |
| --- | --- | --- |
| 1 | 驱动 | `reserve-NNN.json` 按三位十进制轮次独占登记 Previous 与 ID，已有预约时拒绝覆盖 |
| 2 | 站点监督程序 | 按 ID 冷启并发布 [Boot](../../test/internal/unattended/site/command.go) 到 `ID.boot.json`，受限凭据置于 `ID.reader/`。驱动只读取管理 CA、所有者证书和密钥，校验 API 自报用户名和 UID |
| 3 | 驱动与观察端 | 每次提交、扩缩容和删除成功后，驱动先发布 `ID.动作.receipt.json`，含请求 UID、代次、资源版本、调用起止时间。回执落盘失败则阻塞，不重发写请求。驱动发布 `ID.G.D.requested.json`，独立观察端重新读取实际库存并发布 `ID.G.D.observed.json`。Observation 中 Actual 必须与原 Milestone 一致，首次就绪另附业务端点、CA 摘要和系统命名空间 UID |
| 4 | 受信访问程序 | 仅接收标准输入中的 AccessRequest，使用固定的 foreign 和 owner 角色，审计通过 fd 3 分别写入 `ID.foreign.audit` 和 `ID.owner.audit`。拒绝必须返回退出码 3、AccessDenied 及空标准输出。站点故障不能计为越权拦截 |
| 5 | 驱动与审核方 | 驱动发布 `ID.finished.json`。审核方先保存原件，再发布 `ID.来源.json` 七份 Capture，最后发布 `ID.attempt.json`，Sources 留空值 null，驱动按采集字节计算并装订。仅 MissingAudit 失败允许来源不齐 |
| 6 | 审核方 | 独立核实 `ID.proposal.json` 对应的本轮原件、回收、链及前项，比较并交换外部检查点，原子刷新 `checkpoint.json`。未收到确认时终止，不能删除预约重试 |

原始证据另以小写 64 位 SHA-256 加 `.origin` 命名，限制每份 16 MiB。仅放入经批准可在站点读取的原件，严禁将凭据和原始响应并入回放目录。全部访问结束后撤销当轮凭据，销毁私钥，独立保留脱敏审计。单独运行本命令不会代替站点冷启服务、独立库存及审核服务。

Cloud 构建机可用 `KUBEBUILDER_ASSETS="$ASSETS" go test -count=1 -tags=unattended_envtest ./test/internal/unattended/site` 启动独立 API，验证缺失身份注入时拒绝接管。该测试不包含真实业务交付。

### 独立采集端

在独立审核进程启动 [collector](../../test/e2e/cloud/unattended/collector/main.go)。所有目录均为独立私有路径，不得指向同一目录。将审核端持有的初始 checkpoint.json 放在 VAULT 中。驱动只能访问 ARCHIVE 和 EXCHANGE。提前校验身份提案，计划 Owner 取紧凑 JSON 数组 `[用户名, UID]` 的 SHA-256。每次冷启动使用新密钥和短期证书。

```sh
go build -mod=readonly -o "$BIN/cloud-collector" ./test/e2e/cloud/unattended/collector
"$BIN/cloud-collector" -archive "$ARCHIVE" -exchange "$EXCHANGE" \
  -source "$SOURCE" -vault "$VAULT" -candidate "$CANDIDATE" \
  -plan "$PLAN" -head "$HEAD" -count "$COUNT" -timeout "$WINDOW" \
  -launcher "$LAUNCHER" -launcher-digest "$LAUNCHER_DIGEST" \
  -rehearsal-identity "$REHEARSAL_IDENTITY" -rehearsal-policy "$REHEARSAL_POLICY"
```

采集端独占 VAULT 中的同序号预约后，直接启动已固定摘要的站点冷启程序。程序收到三个固定参数（平台、来源目录、交换目录）和标准输入的预约 JSON。只允许站点预装且已核验的程序，审计文件不能指定命令。启动程序向站点监督服务提交一次冷启，成功后退出。若返回不明，保留预约并核对原 UID。

| 来源目录中的输入 | 处理方式 |
| --- | --- |
| `ID.boot.json` 与 `ID.observer/` | 冷启程序提供 Boot 与独立的 management.ca、observer.token、observer.json。后者包含 Namespace、Name、UID、SystemUID、GatewayEvidenceUID、ProbeJournal。采集端用自省和 kube-system UID 确认 capz-site-observer，读取原 Identity、Policy 和指定申请 |
| `ID.G.D.observed.json` | 由独立业务观察端给出实际 Observation 和原件摘要。每代在管理 API 复读原申请、声明和交付状态。删除后须 NotFound，另核实库存 |
| `ID.target.json` 与 `ID.workload.ca` | 平台采集提供控制面 VMUUID、AttemptUID、Server 和 CASHA256。采集端每 250 ms 新建 TLS 连接访问前端 readyz。首次健康后写 `ID.monitoring`，401、403、证书错误、重定向或超过 3 秒的采样缺口均不算中断 |
| `ID.stop.json` | 独立记录 AttemptUID、VMUUID 和 StopRequestedAt。审核端保留从停机发出前健康到恢复的原始序列。缺少停机请求或无法确认恢复时拒绝签收 |
| `ID.来源.json` 与 `ID.attempt.json` | 七个来源取 Management、Platform、Gateway、Inventory、Login、Workload、Network。各自提交原始 Capture，保留审批、站点、游标、事件位置和实际时间，OriginDigest、Summary 保持空串。各来源独立完成后最后原子发布 Attempt。原件以无前缀、无扩展名的 SHA-256 命名 |
| 审核归档 | 采集端以原始字节固化各来源，逐项重算摘要并向交换目录提供摘要绑定的 Capture。收到驱动提案后，从原检查点独立追加同一行，重读并校验完整台账和各来源，再原子推进权威检查点及对外投影 |

观察账号的短期令牌由独立签发器在同一私有目录原子替换。采集器在发起新请求前重新读取文件，令牌变化时用原管理 CA 和服务端自省核验原账号、UID 及管理集群身份，要求 audience 集合与首次确认值一致。旧令牌重放、链接、权限过宽、目录替换或身份核验失败都会拒绝请求。令牌刷新不重建已断开的观测流。

控制平面中断从持续探测中取第一个失败样本和随后首次恢复的样本。控制器持久化的 StopClaimed 是停机请求认领时间，须在首个健康样本之后，且不能迟于第一个失败样本。使用 `ID.G.maintenance.json` 中同一 Machine、Node、VM、原 StopID 和 StopTask 与网关及平台记录交叉核验。StopClaimed 不参与计算平台动作完成时间。每个阶段均以原清理回执复核来宾与平台双侧不可读。

### 七源的现场取数

- **管理面**。独立观察服务账号在租户申请前，先读取空基线，再从原资源版本连续 watch 系统命名空间指定 UID 的 `capz-member-evidence` 和本轮独占租户命名空间的 ZStackMachine。禁止跨命名空间读取。首次观察原创建完成、已撤权且独立复核的停启状态、原退役进入回收站时，分别发布 `ID.原操作ID.visible.json`。退役需额外匹配同一 ZStackMachine 的 `status.operation.taskID`。两路先后顺序不影响第一次观测时间。仅当 HTTP 正常结束、JSON 帧完整且全部消费，才可在原时限内等待一秒，按同一范围和最后处理的资源版本继续观察。空流沿用其起始版本。续看后的事件以实际收到的时间计入逐次延迟。遇到 HTTP 410、版本丢失、异常断流、旧任务、操作身份改变或时间异常均阻塞，禁止重新列举当前状态补签。
- **平台**。只读操作端核验预约、操作和账号后，向 [native.py](../../test/internal/unattended/site/native.py) 依次传入平台名、项目账号 UUID、原 VM UUID 和原任务 UUID，标准输入为上述单条可见性记录。只允许显式的本次测试上下文，拒绝查询审计正文。程序通过官方 CLI 的只读 ZQL 分别请求原 VM 终态、该机审计元数据、相同 VM 终态复核，退役另读原根盘。保留输出至 `ID.原操作ID.native.json`。不得在动作尚未确认时重发写入。按身份、任务、具体 API 名、审核主体及动作区间核对，前后状态改变或存在同秒后续写入都拒绝。
- **执行身份**。计划中的 Automation 是紧凑 JSON 数组 `[平台名, 资源所属账号 UUID, 执行主体 UUID]` 的 SHA-256 摘要，带 `sha256:` 前缀。逐项核对原始审计的 `operatorAccountUuid`。Cloud 资源必须归属绑定的 Normal 账号，仅允许获批的专用子用户执行，父账号和其他子用户均不能代替。ZSvirt 由绑定的 Normal 账号直接执行。
- **连续回读**。也可在可信只读操作端调用 [watch_native.py](../../test/internal/unattended/site/watch_native.py)，使用 `python3 -B watch_native.py cloud "$ACCOUNT" "$ATTEMPT" "$SOURCE" "$SECONDS_LEFT"`。仅在独立核验预约和账号、确认私有 SOURCE 由本次观察端独占写入后启动。脚本按同一申请、集群和基础设施 UID 关联四组 VM、根盘与成员，以独占文件逐次固化 16 条平台查询结果。跨轮混入、重复任务、权限不符、已有同名结果或超时均停止，不能据此推断 Actions 已签收。
- **时间**。外部时钟证明中保留 Platform、Manager、Authority、OffsetMinutes、From、Until。OffsetMinutes 必须来自独立的时区核验，不能默认为操作端时区。平台原生状态时间保留原精度，秒精度按整秒下界计算延迟上界。审核日志的 createTime 是落库时间，不能充当完成时间。另列 createTime 减 duration 推得的开始时刻至首次可见的差值作为交叉核验，不能替换终态时间。无法证明 lastOpDate 对应本次原动作时拒绝签收。
- **业务、网络**。前三个阶段的 Observation.Origin 指向独立获得的 WorkloadReport 原件。只读观察端从指定 ProbeJournal 读取最新一轮，核对原系统和集群 UID、版本、成员、节点角色、探针落点和一分钟新鲜度，并逐项验证 PodIP、ClusterIP、DNS 的本轮响应及清理状态。工作节点缩至一台时要求明确的 SingleWorker。
- **网关**。取原站点本轮独立的 events.jsonl，保存为 `ID.events.jsonl`。按原引用分组，每次已派发操作须依次通过签发、激活、派发、会话失效读回、执行、撤销和检查。另核实两通道的访问审计、目标与主体摘要。未派发的四类结果分别归档并计数，包括签发被拒、签发后未激活、激活后执行被拒，以及网关在撤销时明确确认已激活但未使用。最后一类必须有同一引用的完整 Issue → Activate → Abandon → Revoke → Inspect 成功记录，仅缺失执行事件不能证明未派发。四类都须确认无 Dispatch 且完成原引用的撤销和检查。Grant、Revoke 只取有效完整派发链中最早的签发和最后一次撤权。没有完整派发链、任一派发缺少成功读回、原引用重放、事件缺失或混入未知分支均拒绝签收。
- **登录和库存**。零登录仍需独立来源的审计起止水位，不允许从缺少日志推断零登录。库存保留冷启身份、原 VM 与根盘、回收、保留清单、失败或待处理项。独立采集端不能替代站点审计系统生成历史事实，单独一份声明不构成交付或清理凭证。

每次尝试（含失败）均按顺序记录 `Special.Bindings`。已登记的 Binding 来自独立读取的身份、策略和账号，复算稳定连接标识。若在登记前中止，审核方须核验原预约、未发出申请、无平台写入、凭据清退和实例关闭的独立记录，再通过 BeforeEnrollment 关联原审计和保留项摘要。此记录只能用于 Blocked/MissingAudit，身份和策略 UID 必须留空，不计入成功轮次。禁止复用预演或前轮的 IdentityUID 和 PolicyUID。原始绑定与每轮测得的停机结果分别保存在 VAULT 的 `ID.binding.json` 和 `ID.outage.json`，装订专项时按台账原顺序引用。保留项、停机采样和各角色审计需另由独立复核端读取原件。

采集端依赖站点已有的冷启程序、独立审计流和只读观测权限。缺少实测来源不能自动补齐。不得把采集端单测结果当作双端验收。

## 只读复核

执行环境通过独立保管渠道注入以下六个 `CAPZ_CLOUD_UNATTENDED_` 变量。不能从待审台账自行推导检查点。

| 后缀 | 要求 |
| --- | --- |
| DIR | 私有绝对目录，放置 ledger.json 和独立 Capture 原文。Capture 文件名为原文 SHA-256 的 64 位小写十六进制加 .json。目录和文件均不允许组或其他用户访问 |
| CANDIDATE | 独立批准的候选索引摘要 |
| PLAN | 首轮前冻结的计划摘要 |
| COUNT | 包括失败在内的完整尝试数 |
| HEAD | 独立记录端最后签收的末项摘要 |
| SPECIAL | 独立审查人批准的 special.json 原文摘要 |

摘要包含 `sha256:` 前缀。使用 `go test -tags=capz_unattended -count=1 -v ./test/e2e/cloud/unattended` 只读复核。缺少变量、对象可被其他用户读取、检查点截断、候选或平台不符均拒绝。审计原件由独立保管人另行核验，回放不会读取原始凭据或自动签收异常专项。

每个正常动作从平台完成到管理端首次可见按同一操作 ID 配对。CreateVM、StopVM、StartVM、RetireVM 每轮覆盖四台原机。每端末尾连续通过段至少 20 条，缺证、不可比、任一次超过 60 秒或 p95 超过 60 秒均不通过。冷启动、停启总时长和整轮耗时另列。报告仅输出尝试数、连续通过数、样本量、p95 和最大值。

当前文档描述执行方法，未出具真实三轮验收结论。

### 专项与中断记录

独立签收的 `special.json` 使用 [Special](../../test/internal/unattended/site/special.go)。按站点、候选、审查人、计划摘要和末项摘要关联本次完整台账。原始审计与恢复审计由审核人分别留存，不允许从正常轮次推断专项结论。

| Cloud 专项 | 必须实测的观测 |
| --- | --- |
| Cancellation | Reclaimed |
| LateResult | ReconciledOnce |
| ExpiredEvidence | Rejected |
| PDB | DrainBlocked |
| ControllerRestart | ResumedOnce |
| TwoTenants | ForeignDenied |

每项附原件、恢复摘要及 UTC 窗口，明确记录待处理、未解释残留、永久清除、泄露和人工干预次数均为零。按台账中所有成功轮次的顺序，逐轮归档原控制面停机请求发出时刻（StopRequestedAt）、API 首次不可达、首次恢复的 UTC 时刻与独立来源摘要。使用首次恢复与首次不可达之差记录纳秒值。若服务在平台确认停止前已经中断，仍从实测不可达时刻起算。复核控制面原机、停止完成、启动完成和双侧清理的对应关系。不得用 VM 任务耗时替代中断实测。
