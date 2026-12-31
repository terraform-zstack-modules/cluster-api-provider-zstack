# 独立 TCP 入口服务

在受管网络内的独立 Linux 入口虚机以非特权用户运行，一个进程独占一个预留地址与一个业务集群。前端透传 TCP，数据端口固定为 6443。管理端仅提供受限的成员接口。计算节点、业务 VM 和控制器均不安装此服务。站点负责独立 IP 预留、监听器生命周期、路由、安全组、时间同步、强身份校验与审计。

## 初始化

1. 核对[两平台入口约束](../../docs/design/endpoint-matrix.md)，在可信构建端运行 `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -trimpath -o site-listener ./cmd/site-listener`，按站点发布流程验证程序摘要。在独立入口虚机准备无其他写入者的本地持久目录，绝对路径、0700，父目录亦须可信。按权限 0600 放置管理服务端证书链 control.crt、私钥 control.key 和控制客户端 CA clients.pem。服务器证书须包含 Control 的 IP SAN。仅管理侧可达该端口，禁止复用业务 API 的 CA 或凭据。
2. 站点从受保护的原始租约和平台实测库存生成下述 JSON。首次只创建空表。绑定或地址改变必须使用新目录和独立预留，禁止覆盖原监听器。授权清单由站点可信签发端维护，支持先启动空表、待实际 VM 和 NIC 确权后再签发授权。
3. 启动后通过原客户端从管理侧和各节点复验。站点使用单独的服务管理进程监督退出和重启，并限制控制端口连接数。仅在该虚机使用本地管理命令，禁止把目录、密钥或授权命令交付租户。

```sh
umask 077
site-listener init "$DIR" < "$SITE_JSON"
site-listener authorize "$DIR" < "$GRANTS_JSON"
site-listener serve "$DIR"
```

## 输入

JSON 字段区分大小写，拒绝重复字段、未知字段和超过 1 MiB 的输入。参考[可执行部署样例](../../test/network/tcp-managed/site_test.go)的 deploy 和 grants。实例中的地址、证书和身份仅供隔离验证。

| 文件 | 格式与来源 |
| --- | --- |
| SITE_JSON | 单一 [site 对象](store.go)。Control 为明确 IPv4:端口，禁止通配地址。Target 取已绑定原租约的 Lease.Target()，Network 来自独立读取的 Basic L3 库存。Binding 包含 requestUID、clusterUID 和 infrastructureUID。AccountUUID、ReservationRevision 固定到原账号和预留修订。 |
| GRANTS_JSON | policy 数组，每项为 ClientSHA256 和 Delegation。前者为客户端叶证书 DER 原始字节的 SHA-256 小写十六进制，后者为[不可变委托](../../internal/automation/frontend/reconcile.go)。Grant.ValidUntil 使用 UTC RFC3339，原地址必须处于独占预留内，节点在指定网络，管理、节点、Pod 和 Service 网段互不重叠。使用管理端相同的可信原件生成各字段。 |

授权命令原子替换**完整授权清单**，不得以成员快照代替。保留仍需使用的所有其他有效授权，省略项立即撤权。完全撤权时传入空数组。重复使用已撤销 ID、变更同 ID 证书或计划均被拒绝。新授权使用全新 GrantID。移交证书时须先隔离原签发者。管理证书及 CA 更换后重启服务。在无有效委托时数据面继续工作，控制接口拒绝读写。

## 事务与恢复

- 仅站点预配置的 mTLS 证书可进入控制端。按当次认证的证书摘要、受信原件及到期时间限定可用计划。控制器在写入前独立核验实际 VM 和 NIC，并用原始凭据检查候选与前端 /readyz。服务端只验证已签收的范围，不能代替平台所有权检查。接口、回执与采样方式见[验收说明](../../test/network/tcp-managed/README.md)。
- 授权和操作共享目录排他锁。listener.json 保存成员、不可复用的修订、按授权及方向分开的回执与已撤销记录。先写临时文件并同步，再原子替换、同步父目录后成功响应。断连或异常退出后用同一目录重启并按原计划读回。校验和仅检查意外损坏，目录必须防篡改且不允许回滚。损坏、丢失或容量不足时停止变更，禁止重新初始化、手工编辑或用过时备份覆盖。文件上限 8 MiB，提前监控容量并规划迁移。
- 新连接从同一已提交成员表读取路由。一般优先最新接入的成员，拨号失败尝试上一成员。替换重叠期先拨新后端。TCP 建连失败时，先在事务中核实计划和成员未变、持久化新修订，再尝试其他成员。这样旧机响应不能用于本轮摘旧。已转发字节的连接不会重放。TLS 或应用层故障由健康探测阻止摘旧，透传服务无法判断应用层响应。正常摘除成员时，既有 TCP 连接继续转发。观测模式下，只有原申请正在删除、两个集群对象都已消失、原授权投射已撤回、成员为空且无进行中替换时，入口才会取消该绑定的拨号并关闭两端连接。后续独立观测再次核实条件且连接数归零后，才记录 Fenced。进程重启会中断已有连接。
- 重叠期间撤权或过期，先隔离原写入者，核对原有成员和计划。站点管理员重新执行 `authorize`，清单中省略旧授权，仅为原计划指定一个新 GrantID 和有效期，可更新客户端证书摘要。委托其余字段必须完全一致。读回已添加回执、新修订和两个成员，再由控制器重新探活、复验前端并摘旧。旧授权不可复用。
- 管理请求记录授权 ID 和请求随机量的摘要、操作类别及 HTTP 结果。授权输入、客户端身份、API 后端数据和凭据不写日志。独立保管站点签发、撤销和系统审计记录。此服务无删除前端、修改网络、创建 VM 或签发管理凭据的权限。

## 退役与独立回查

本机站点操作员可用 `site-listener status "$DIR"` 只读查看成员修订 Revision、成员数 Members、未明确撤销的授权数 Enabled（包括已过期项）以及未完成替换 Replacing。成员变化、重叠期拨号回退及未完成计划的授权移交均会推进修订。失去控制权限不影响本地只读检查。

| 当前读数 | 后续动作 |
| --- | --- |
| 本计划 Removed，但还有外部成员 | 按本计划完成摘除，保留其他成员与前端。外部人员自行清退其成员，不能以本计划释放共享资源。 |
| 空表、仍有授权或替换未完成 | 核实未决回执和所有写入者。空表不能证明没有发布者。 |
| 空表、无授权、无替换 | 仍须独立核对发布者隔离、租约、归属与资源消失，才可由管理端判定释放。 |

站点状态不能直接生成 [18.3 Release](../../internal/automation/lease/store.go) 的授权证据。原记录要求新鲜的 NoOtherUsers 和 PublishersAbsent，Publisher 为空，Fenced 等于原绑定，ReservationRevision 一致，观测晚于绑定和删除，且原集群对象已不存在。不可由监听器自行签发。

## 自动签发模式

使用独立持久目录并准备同样的控制证书和客户端信任链。启动命令为 `site-listener projected "$DIR" < "$SOURCE_JSON"`。输入 [projectionSource](projected.go) 的 File、Control、Address、AccountUUID、FrontendID、ListenerID，由站点管理员固定控制地址及原前端身份。File 为只读的 listener.json 绝对路径，来自[独立签发器](../../internal/automation/orchestrator/issuer/README.md)的受保护投影。仅投递这一项，不传递平台凭据。使用原子替换的文件，避免固定到旧文件的 subPath 挂载。确保刷新延迟短于 FreshUntil 的剩余时长，超时将拒绝控制操作。

首次启动等待唯一、有效且匹配站点身份的委托。重启使用持久状态，控制操作仍需新鲜投影。缺失、重复、过期或错绑的授权均不能修改成员。前端数据转发与控制授权分别恢复，回收前须核对已摘除原成员和独立的发布者隔离证据。

## 独占前端与库存联动

无人值守站点使用 `site-listener observed "$DIR" < "$CONFIG"`。仅在管理集群独立前端上以专属 ServiceAccount 运行一个副本，固定可接收真实预留地址的网络接口和持久卷。管理命名空间绑定 [address.yaml](../../config/automation/address.yaml)，批准的租户命名空间绑定 [address-tenant.yaml](../../config/automation/address-tenant.yaml)。不授予 Secret、申请更新、租约更新、IPAM 或平台权限。管理器、签发器和租户均不能修改这两个库存来源。

1. 预置 [IPAM 和账本](../../docs/design/endpoint-lease.md)。`capz-address-inventory` 的 records.json 初值为 `{}`，只由本站点独立观测角色 CAS 更新。提供方在单独的 `capz-address-ownership` 中按 IPv4 写入 records.json，格式为 Observation。核实该项目的实际预留、网卡占用和外部发布者后，签收 noOtherUsers 和 publishersAbsent 为真，publisher 和 fenced 为空，填写独立 revision、对应 reservationRevision、observedAt 与 validUntil。此处核实范围为该专属监听器以外的使用者。过期前由独立来源重新核实，观测角色不能延长其时效。没有独占证明、版本错配或存在其他使用者时不能签收。
2. 按 [observerConfig](observer.go) 固定 SystemNamespace、Namespace、Control、Frontend 和五个 UID。LedgerUID 对应租约，IPAMUID 对应预留，OwnershipUID 对应独立来源，InventoryUID 对应观测结果，PolicyUID 对应 capz-gateway-permits。准备与 serve 相同的控制证书。仅首次在核实为空且权限为 0700 的专属持久目录内创建 0600 文件 bootstrap.ready，内容为 InventoryUID 原文且无换行。首次绑定消耗此文件，不能通过重建文件或删除状态恢复。故障时隔离入口并从可信备份恢复。
3. 进程成功绑定数据和控制端口后，每五秒直接读回独立证明、原委托、账本和签发器授权。每次只发布当前地址的观测，最多有效二十秒。首次签发成员委托后持久固定申请和双 UID。删除时核对原申请、终结器、集群对象均已消失、发布授权已撤销、在途转发已结束、成员和未决替换均已清空，持久禁止旧授权后才能按原绑定发布释放证据。只有账本已释放、独占证明和委托仍有效、新申请及双 UID 均不同并收到独立签发的新委托，才可在原独占前端上接管下一次交付。重新分派前端必须更换委托版本并重新审批。不能与 init、authorize 或 projected 共用目录。
