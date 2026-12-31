# ZSvirt 无人值守验收

## 独立授权与隔离

使用本端批准的候选和独立审计计划。冻结连接、站点、项目、Normal 账号、原镜像映射、业务网络、规格以及保留库存。仅允许受信 Gateway 以原 Normal 账号执行批准动作。API 拒绝时禁止切换到管理员、Native、另一连接或 Cloud。工作主网须同时满足 DHCP 与 UserData 能力，系统端口组不能用于节点引导。对外 TCP 入口使用独占私网地址，核实租约、路由、证书 SAN 及原成员。ZSvirt 不申请 Cloud EIP。

按每轮峰值四台业务 VM 核算 CPU、内存与逻辑主存储。额外预留跳板、缓存、失败轮次和故障专项的容量。保留在回收站中的根盘仍可能占用逻辑容量。容量不足时保留阻塞原因，禁止强制清空回收站或调整全局回收策略。

在冻结业务网络前，用同端口组的新租约核对 DHCP 选项 6 和节点实际使用的上游 DNS。确认站点域名能经 UDP 和 TCP 53 解析，且上游不会转发回本集群的 CoreDNS。缺失有效上游会导致 CoreDNS 反复退出，即使节点均已就绪，网络验收也不能通过。

## 运行三轮

编译前先确认已包含 20.9 的共享采集与回放包 `test/internal/unattended/site`。在可信构建机编译专用租户驱动。站点监督端、审计端和权威检查点必须独立于租户驱动。按[公共交换约定](cloud-unattended.md#启动与私有交换目录)单独建立本端归档与交换目录，两者均使用绝对路径和 0700 权限，文件使用 0600。输入参数来自独立审批，禁止从待验归档自行提取授权。

```sh
go build -mod=readonly -o "$BIN/zsvirt-collector" ./test/e2e/zsvirt/unattended/collector
go build -mod=readonly -o "$BIN/zsvirt-journey" ./test/e2e/zsvirt/unattended/cmd
# 独立观察端先启动，在独立会话中等待租户驱动
"$BIN/zsvirt-collector" -archive "$ARCHIVE" -exchange "$EXCHANGE" \
  -vault "$VAULT" -source "$SOURCE" -launcher "$LAUNCHER" -launcher-digest "$APPROVED_LAUNCHER" \
  -rehearsal-identity "$IDENTITY_UID" -rehearsal-policy "$POLICY_UID" \
  -candidate "$CANDIDATE" -plan "$PLAN" -head "$HEAD" -count "$COUNT" -timeout "$WINDOW"

# 租户驱动使用同一外部检查点及候选摘要
"$BIN/zsvirt-journey" -archive "$ARCHIVE" -exchange "$EXCHANGE" \
  -reader "$BIN/reader" -reader-digest "$APPROVED_READER" \
  -candidate "$CANDIDATE" -plan "$PLAN" -head "$HEAD" -count "$COUNT" -timeout "$WINDOW"
```

1. 站点监督端使用新管理实例冷启，核对批准的控制器、模板和双盘摘要，证明之前的身份、授权和回执均未继承。独立记录管理、平台、业务、网络、登录、Gateway 和库存七类原件与时钟。为两名租户分别签发受限身份。
2. 普通用户只提交 1+2 申请。先确认外租户不能取得访问材料，再用原所有者的短期凭据核验前端、CA 和业务系统 UID。独立检查 PodIP、ClusterIP 与 DNS，按原 UID 和资源版本扩至三个 Worker，再缩至一个并核对降级原因。
3. 删除原申请，逐一核对原 VM、根盘、标签、IP、监听器成员、会话、审批与保留库存。要求 VM 为 Destroyed、原根盘为 Deleted，保留库存前后一致。失败轮次留在台账中，重新累计连续三次。响应丢失时按原操作只读核对，不重提。不得用手动收尾补齐通过记录。

## 本端平台回执

监督端独立核对预约、批准的 Normal 账号和独享目录后，在创建申请前启动[连续回读](../../test/internal/unattended/site/watch_native.py)。平台查询只经 `zsvirt-cli --context capz-zsvirt` 执行。独立只读账号仅用于核验，所有业务写操作仍由 Gateway 执行。

```sh
python3 -B test/internal/unattended/site/watch_native.py zsvirt \
  "$ACCOUNT" "$ATTEMPT" "$SOURCE" "$SECONDS_LEFT"
```

按[七源采集约定](cloud-unattended.md#七源的现场取数)，逐一核对原 VM、根盘、审核主体和任务。正常轮次四组 VM 对应 16 条回执，覆盖创建、停机、启动和退役。CLI 会话失效、来源不匹配或观察中断时保留失败轮，禁止另换身份补写成功记录。

分别核验平台写入者、只读查询者和租户身份。按[平台审计规则](../../test/internal/unattended/site/platform.go)，本端每条原生日志的 `operatorAccountUuid` 必须等于独立读取的连接 `AccountUUID` 和动作回执的 `Account`，均为本轮批准的 Normal 账号。将 `["zsvirt",资源账号UUID,操作员UUID]` 按 Go 的 JSON 字符串数组紧凑编码，计算 SHA-256 并加上 `sha256:` 前缀，与计划的 `Automation` 比对。另核对原 VM、任务、动作对应的 API、成功标志和时间窗口。即使查询者能读到结果，也不能用查询者代替原动作主体。

管理端对每一份新颁发的客户端证书执行 SelfSubjectReview，核实实际用户名、UID 和所属组。签发器若丢弃 X509UID，应在提交申请前拒绝该身份。仅检查 CSR 或证书的 CN 无法证明绑定正确。

## 登录与网络证据

记录正式申请前自动预置使用的控制台、登录时间和通道关闭或隔离证据。独立核查预置结束后的平台审计和业务机登录。一旦发现新增人工操作、身份不明或审计缺失，保留原件并阻断签收。

分别保存管理隔离网和业务网关的起止路由、防火墙规则与计数器，核对同一网络实例和同一采集窗口。网关计数不覆盖同一二层网络内的直连流量。TLS 包数不能证明请求主体。结合原 VM 的网卡、路由、[运行库存](../../test/internal/unattended/site/report/README.md)和预载清单复核，不把缺失数据记为零。

### 观察角色与撤权

在[站点基础权限](../../test/release/v03/site/roles.py)之上，按[试验角色模板](../../test/internal/unattended/site/report/roles.py)为单申请命名空间生成三组 Role 与 RoleBinding，共六个对象。表中的 ServiceAccount 均属于原管理命名空间。

| 角色所在命名空间 | Role 与 RoleBinding 名称 | ServiceAccount | 附加只读范围 |
| --- | --- | --- | --- |
| 租户 | `capz-trial-report` | `capz-site-reader` | Machine、MachineSet、ZStackMachine 和指定的 Worker MachineDeployment |
| 租户 | `capz-trial-events` | `capz-site-observer` | 本申请及同名 Cluster 的变更 |
| 管理 | `capz-trial-events` | `capz-site-observer` | `capz-maintenance` 和 `capz-address-leases` 两份 ConfigMap |

创建前确认六个对象均不存在。逐项保存创建回执，按原 UID、资源版本、规则和主体核对，只撤销本轮确认创建的权限。先删除绑定再删除角色，逐项复查对象不存在，并用原主体的 SelfSubjectAccessReview 验证新增权限已失效。管理 API 不可达时单列未核验项，不能用凭据文件消失推断撤权完成。

## 中断与失败采集

保留原预约、外部检查点、首次故障时间、最后一次实际观测、已完成阶段的 UID 与原件摘要。单列自动处理和人工清退，分别记录原资源终态与未核销项。用同一预约串联失败证据，禁止覆写前次记录或将干预后结果计为成功。

- **登记前中断**。仅在独立证明确未登记、未发申请、无平台写入、已撤除凭据、已销毁实例且前后保留库存一致后，才可按 [BootClosure](../../test/internal/unattended/site/boot_closure.go) 填写 `Binding.BeforeEnrollment`。绑定本轮计划、审计与保留清单摘要。该分支仅接受 `Normal` 轮次的 `Blocked/MissingAudit`，申请、集群、基础设施、Identity 与 Policy UID 均为空，成员和回收列表均为显式空数组。不得借用预演或前轮身份。
- **登记后中断**。保留真实身份、策略和连接绑定，按原操作核对任务、网关派发和退出回读。申请删除中或原件不全时，保留待核状态。只有确认原写入方已隔离、清退已核实且审核方已确认检查点，才能开启新预约。失败轮次保留在累计次数中，连续通过次数重新计算。

## 专项与独立回放

按 [专项格式](../../test/internal/unattended/site/special.go) 保存下列独立原件、恢复证据及 UTC 起止时间。六项均要求没有未解释残留、待核操作、永久清除、泄露和人工干预。专项不能抵扣正常轮次。

| 场景 | 预期观测 | 核实内容 |
| --- | --- | --- |
| GatewayDenied | Rejected | 作用域不符时无平台写入、无管理员或 Native 回退 |
| Cancellation | Reclaimed | 仅清退原申请持有的资源，核对旧授权撤销 |
| Disconnect | OutcomeUnknown | 断连隔离，按原任务、VM 和操作证据核销 |
| DelayedCleanup | DeliveryBlocked | 双侧凭据清理得到证实前不得交付 |
| PDB | DrainBlocked | 受保护 Pod 阻止驱逐时不得删机 |
| TwoTenants | ForeignDenied | 外租户不能读取、变更或删除原申请 |

对成功轮次独立测量原控制面 API 的首次中断和恢复。记录发出停机请求、API 不可达、停启确认、恢复、清理和原件关联，禁止用任务耗时替代中断时间。正常动作逐次及 p95 都必须在 60 秒内。分别核查管理器与 Gateway 的状态、事件、日志和审计阳性对照，确认无泄露、已撤权、会话已注销、重放被拒绝。

由审核方独立设置 `CAPZ_ZSVIRT_UNATTENDED_` 前缀的 `DIR`、`CANDIDATE`、`PLAN`、`HEAD`、`COUNT`、`SPECIAL`。无批准摘要、缺原件、重复原件或跨平台台账均应拒绝。

```sh
go test -count=1 -tags=capz_unattended -v -run '^TestZSvirtReplay$' ./test/e2e/zsvirt/unattended
```

本入口只核对本端证据。两端独立性还需用共同候选的双端回放核查。

仅在测试站点完成本轮独立封存后，按[双平台测试资源清退说明](../../test/e2e/cleanup/README.md)逐机复核并释放已批准的回收站资源。清退不计入验收。
