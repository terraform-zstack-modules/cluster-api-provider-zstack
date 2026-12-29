# 管理器的双平台登记

管理器按只读登记文件选择平台。只有管理员能签发和替换登记、平台凭据、CA 和逐机证据。管理器仅挂载只读卷，不允许业务租户取得平台凭据或修改受保护的绑定。文件使用绝对路径，普通文件不大于 1 MiB，不含写入权限位，JSON 拒绝重复和未知字段。轮转使用原子替换，保留相同后端的 connectionID，重新登记到另一后端必须换 ID。

每条授权默认使用 HTTPS 和 `caSecret`。仅在[平台 HTTP 例外](../../docs/design/connection.md)适用时，在该条授权中设置 `"allowInsecureHTTP": true`、`"endpoint": "http://192.168.10.20:8080"` 并省略 `caSecret`。该传输会暴露凭据和会话，不能用于不受控网络。

## 选择版本

- [version 1](../../docs/design/registration.md) 保持 Cloud managed 首机预留、计算规格和单独回收授权，无逐机撤除能力。
- [version 2 合成示例](testdata/registration-v2.json) 可同时登记 cloud 和 zsvirt，示例已过期且不提供任何授权。传入 `--registration-file=/etc/capz/registration.json` 和 `--cleanup-dir=/etc/capz/cleanup`。缺少后者会阻塞 v2 机器操作。只读状态客户端无需访问该目录。不同版本的登记不能混写或通过改版本号直接升级。

版本 2 仅接受 external，入口在 CAPI Cluster 的 spec.controlPlaneEndpoint，使用 IPv4 和 6443，ZStackCluster 不填该字段。按 [独立入口约定](../../docs/design/endpoint-matrix.md) 由管理员管理 TCP 透传监听、成员和切换，保护预留段，检查地址独占、双向路由、后端健康探测和证书 SAN。登记中的授权号、前端、监听、所有者和当前版本来自管理员实测，随清单到期。每次项目会话都在线核对平台、权限、Basic L3、DHCP、Userdata 和两份地址范围，检查预留与分配池、网关互斥。管理器不写成员或释放前端，地址预检不证明后端健康。

绑定中的 externalID 使用 [ExternalID](external.go) 计算，输出是八个 UTF-8 字符串组成的有序数组经 Go json.Marshal 编码后取 SHA-256 的小写十六进制值。顺序为 accountUUID、endpoint（平台 API）、reservation.id、frontend.id、frontend.listenerID、frontend.owner、frontend.reservedCIDR、infrastructureUID。交付审批应从独立登记计算，并另核对集群、网络、作用域和实际地址。

- Cloud 使用受限子用户，凭据 JSON 包含 accountName、userName、password。Native 要求单独的 nativeIsolation，核实实际用户 UUID、DEFAULT-READ 等默认越权路径已关闭、另一租户实测拒绝、报告摘要和覆盖登记期的有效时间。管理员须在授权失效或越权策略变化时撤销登记。运行时核对登录主体和实际所需 API，无法从 API 允许列表反推其他读权限均已禁用。
- ZSvirt 使用独立项目的 Normal 账号，凭据 JSON 仅含 accountName、password。只允许受控 Gateway，平台凭据仅用于受信服务。在线核对账号状态、实授角色策略、网络范围、标签读取和撤除权限。没有 Native 回退。
- 每个角色指定 rootDiskGiB，并选择 offeringID 或同时提供 cpu 和 memoryBytes。版本、镜像、节点角色报告、投递与隔离证明必须是同一组合。证据中的清理方法按[两端验收](../../test/bootstrap/revoke/README.md)分别锁定。回收要求显式 Delay、专属根盘、保留边界清晰且没有待处理的受管成员。外部管理员负责先摘除相应后端。

## 新建前的日志审计

授权方独立核验精确部署版本和生效配置。没有 `evidence.logScope` 的历史 v2 登记继续使用原口径，使用无敏感内容的不同随机标记，扫描管理服务、平台 API、宿主机、审计、状态及事件中的明文和编码形式。存在残留或覆盖不完整时必须撤下创建授权。管理器不代替现场扫描。

- evidence.platformImageDigest、configurationDigest 分别来自受控平台构建和当前配置清单。evidence.logIsolationDigest 指向审计报告。三者与节点镜像摘要均使用 sha256 前缀和 64 位小写十六进制值。
- evidence.logIsolation 记录独立报告中的平台、连接、项目、账号、网络、服务和 SDK 版本、入口授权模式、节点镜像 ID 与摘要、平台镜像摘要和配置摘要，以及 scannedAt、validUntil、noSensitiveOutput。登记服务须从独立报告录入目标，不能用现有登记反推审计通过。每次配置、版本或镜像变更必须重新核验。
- 缺少报告、发现泄漏、报告过期或目标不匹配时不向平台新提交 VM。已提交操作的回读、逐机撤除和回收仍需各自有效的身份、权限和登记。样例均已过期，不代表现场放行。

## 逐机证据

目录由独立受信控制面原子投射两个文件。授权方和来宾观察方分别签发，不能从待删除标签反推原绑定。授权文件由独立创建回执登记，观察文件通过防重放、能核验来宾身份的通道更新。禁止从来宾自行提交的布尔量生成证明。保护卷和上游发布流程是信任前提，控制器不提供采集代理或签名服务。

1. `<VMUUID>.grant.json` 包含 ref、validUntil、nodeUID、fullRead、allowRemove、allowIsolate、cancel、maintenanceApproved。fullRead 确认能查询完整标签。cancel 必须符合两个管理对象的实际删除状态。对受控停启另行批准维护窗口。禁止管理器自行停启。
2. `<VMUUID>.guest.json` 包含相同 ref 和 nodeUID、observedAt、validUntil、outcome（Pending、Consumed、Failed、Expired）、originalChannel（Present 或 Absent）、protected、isolationAccepted、isolated、deliveryStopped、credentialsInvalid、stopStartVerified。时间为 RFC 3339。现场观察有效期不超过两分钟，不得晚于逐机授权或登记到期。网络超时、权限不足和元数据服务故障不能登记为 Absent。StopStart 必须另有批准和停启核实记录。
3. 两文件 ref 含 machineInfrastructureUID、accountUUID、tagUUID、access、cleanupMethod，以及与创建认领一致的 delivery。delivery 使用 [vm.Delivery](../services/vm/cleanup.go) 的 Go JSON 字段 Create、Version、ImageID、NetworkID。Create 包含 Binding、Action（创建为 1）、ID，Binding 包含 Scope、ClusterUID、MachineUID、VMUUID。Scope 包含 Platform、Namespace、ConnectionID、Project。Version 包含 SecretUID、ResourceVersion 和 Channel（UserData）。不得记录引导内容、摘要、认证材料。完整结构和合成样例见 [cleanup.go](cleanup.go) 和 [cleanup_test.go](cleanup_test.go)。

外部代理监听取消、过期和引导失败，按授权隔离、停止投递、使凭据失效，并投射受理及完成证据。控制器不通过只读目录发送命令。缺失、过期、身份冲突、撤除期间变更或任一侧仍可读都会阻塞清理确认。删除前还须复核完成隔离和凭据失效。回收已认领时仅恢复原回收任务，不再次删除标签。

Cloud 5.5.22.430 和 ZSvirt 1.2.0.62 在删除引导标签后仍能从来宾读取原材料。上述版本只允许登记 StopStart，仍须独立核实隔离、维护授权及重启后复读。历史登记还要求独立验证平台日志写入前脱敏。平台自动重连可能重新部署 KVM 代理。代理版本、安装源或脱敏配置变化须使旧日志证明失效，重验前不得投递新引导材料。

## 自动登记与历史登记共存

[自动登记协调器](../automation/registration/reconcile.go)只处理 Gateway 方式的 v2 条目。每条自动登记都要有申请 UID 和 `evidence.logScope=CAPZ`。此范围仅核验 CAPZ 本身的日志、Status、事件、操作审计及 CAPZ 发起的会话清理。平台和宿主机日志、平台全局会话不在这项证明内。历史登记不能仅靠改写标记取得新的创建权限。旧版严格解析器会拒绝新增字段，所有读端都要先升级，回退前先撤下自动条目并保留回执。

1. 在管理命名空间预置独立的 `capz-registration` Opaque Secret 并固定它的 UID。新环境用 `{"version":2,"grants":[]}` 初始化 `registration.json`，用 `{}` 初始化 `receipts.json`。已有登记保留原内容，不能覆盖。只向读取登记的进程挂载前一个文件。后者只供授权的协调器保管原声明、对象 UID、入口和审批版本。两者不保存平台凭据或引导内容。Secret 全部数据合计最多 1 MiB，空间不足时保留原版本并拒绝写入。
2. 使用非缓存客户端和申请主体的受限客户端，先确认策略、预算和入口。每次首次创建前保存声明指纹，记录每个已确认的对象 UID。绑定入口后，按双 UID 和原七个对象恢复登记。原控制器仍负责写入基础设施绑定。扩缩容不覆盖原声明，已绑定集合缺件或 UID 改变时阻塞。
3. 管理进程须接入受保护的授权解析、会话撤销和 `Store.CurrentPublication`。读端在写入前核对当前登记摘要和授权，不信任过期挂载。自动登记禁止从租户命名空间读取同名凭据登录。轮转须先确认旧会话失效，再发布新登记。撤权按原摘要撤下对应条目，保留 `ReadOriginal` 的对账依据。原任务读取仍须通过独立的只读授权。授权、审计或撤销结果未知时不得继续新建。

在隔离的管理 API 测试环境中配置仓库锁定的 envtest 资产，执行 `go test -count=1 ./internal/automation/registration ./internal/registration ./internal/delivery`。管理 API 重放和并发测试使用模拟平台目录，不能据此签收站点 Gateway 或完整交付链。
