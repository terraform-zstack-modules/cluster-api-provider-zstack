# 隔离管理集群的真实目录探针

仅在新建且获准的 Cloud 私有管理集群中逐端执行。两个平台分别使用独立部署、身份、出口、证书、存储与日志。本文仅部署一次性目录探针，**不授予平台写入**。生成清单和通过单测不能证明真实站点权限。

## 准备输入

1. 核实当前 kubectl 上下文及管理集群 UID，单独创建两个空的专用命名空间，示例为 `capz-lab-gateway` 与 `capz-lab-probe`。前者仅受信站点工作负载可使用，后者仅存探针的临时认领，禁止复用正式写台账。确认 NetworkPolicy 实际生效、无额外放行策略、仅私网可达、平台无通用直连出口。以 [README](README.md) 命令构建程序，放入独立 Linux 镜像的 /site-gateway，按不可变摘要预载到所有可调度的管理节点。
2. 在前者准备只读平台登录 Secret gateway-platform-login（键 credentials）。默认 HTTPS 还需平台 CA Secret gateway-platform-ca（键 ca.crt）。仅在隔离网络内允许管理员按 [README](README.md) 显式登记平台 HTTP，此时不创建平台 CA Secret。独立核实主体、版本、项目、镜像、规格和完整网络范围。创建 gateway-permits ConfigMap，按[受信许可](README.md)投射仅一条 ResolveCatalog，Target 只有真实 RequestUID 和 Action。计算摘要时由授权源构造 `gateway.Command{Target: target}` 调用 Digest，禁止用提交方的请求正文作审批依据。记录许可对象和所用 Secret 的 UID，以及每份 Secret 的 resourceVersion。由管理员预置独占 gateway-ledger PVC，卷根按 65532 组权限预备，避免 kubelet 递归改写权限；其下 ledger 目录归 UID 65532 所有、0700，禁止使用临时卷或复用其他站点目录。
3. 在同一命名空间预置下列配置。密钥必须来自管理端的独立签发和受控挂载。服务端 SAN 覆盖 `site-gateway.<专用命名空间>.svc`，调用者使用独立 ClientAuth 叶证书。不得把密钥、真实标识、原始日志或配置提交到仓库。

| 名称 | 类型与内容 |
| --- | --- |
| site-gateway-tls、gateway-probe-tls | 两个独立 Secret。各自的 ca.crt、tls.crt 和 tls.key 分别为对端信任根、本端证书及私钥 |
| site-gateway-config | ConfigMap 的 config.json，按 [config](../../../cmd/site-gateway/main.go) 结构设置。Listen 取 PodIP，StateDirectory 为 /state/ledger。ClientCA、Certificate、Key 指向 /tls 下对应文件。CallerSPKI 固定探针公钥。Platform 配置见 README，PolicyName 为 gateway-permits，PolicyUID 为该对象 UID |
| gateway-probe-config | 独立 ConfigMap 的 config.json。挂载路径同上，使用探针证书。Platform 只需同一站点、范围、受控配置名与版本元数据，无平台密钥。Probe.URL 为 `https://site-gateway.<专用命名空间>.svc:8443/issuer`，另提供服务端 ServerSPKI、独立 JournalNamespace 及仅含上述 Target 的 Command |

**最小权限复核。** 服务端只能 get 指定许可、平台登录 Secret 和 HTTPS 模式下的平台 CA Secret。探针仅 get 指定许可，另有专用空命名空间内 ConfigMap 的 get、list、create、delete，用于未知回执恢复和条件删除。两端都不能修改许可、列举 Secret 或管理 Pod。配置和 TLS 由 kubelet 挂载，无需额外读取权限。禁止向非管理员授予同命名空间创建 Pod、exec、修改证书、通过标签伪装调用方或绑定服务账号的权限。正式写台账另需禁止篡改或删除永久认领的准入保护。

## 部署和验收

[deploy.py](deploy.py) 仅输出 JSON，不调用集群。输入仅含私网路由与镜像元数据，以下为示意。分别列出实际管理 API、DNS 的 Service 与后端 IPv4，以及实际平台私网 IPv4。严禁宽网段。策略按 Pod 标签选择调用方，平台端口只从网关放行。

```json
{
  "namespace": "capz-lab-gateway",
  "probeJournal": "capz-lab-probe",
  "image": "gateway@sha256:<已预载的64位小写摘要>",
  "apiIPs": ["10.3.0.1", "10.1.0.8"],
  "apiPorts": [443, 6443],
  "dnsIPs": ["10.3.0.10", "10.2.0.20"],
  "allowInsecureHTTP": false,
  "platformIPs": ["10.1.0.30"],
  "platformPort": 443
}
```

HTTP 场景下，将路由输入的 `allowInsecureHTTP` 设置为布尔值 true，并将 `platformIPs` 限为一个 RFC 1918 IPv4。核实该地址和 `platformPort` 与网关配置 `Platform.Access.Registration.Endpoint` 完全一致。路由开关仅收紧 Secret 读取权限。实际 HTTP 仍需在管理员配置中设置 `Platform.Access.Registration.AllowInsecureHTTP`。两端的 TLS Secret、ClientCA、证书和 SPKI 要求保持不变。清单始终限制为目录查询。

先核对清单、命名空间和上下文。仅使用 create，遇到同名资源停止，不覆盖已有资源。下列命令从本目录执行。LAB_CONTEXT 与 LAB_NS 必须指向新建的专用管理环境。先验证 RBAC 与真实出口隔离，再运行探针。

```sh
set -eu
umask 077
: "${LAB_CONTEXT:?}" "${LAB_NS:?}" "${ROUTES:?}" "${PRIVATE_DIR:?}"
python3 -B deploy.py server < "$ROUTES" > "$PRIVATE_DIR/server.json"
python3 -B deploy.py probe < "$ROUTES" > "$PRIVATE_DIR/probe.json"
kubectl --context "$LAB_CONTEXT" create --dry-run=server -f "$PRIVATE_DIR/server.json"
kubectl --context "$LAB_CONTEXT" create -f "$PRIVATE_DIR/server.json"
kubectl --context "$LAB_CONTEXT" -n "$LAB_NS" wait --timeout=120s --for=condition=Ready pod/site-gateway
kubectl --context "$LAB_CONTEXT" -n "$LAB_NS" auth can-i get secret/gateway-platform-login --as="system:serviceaccount:$LAB_NS:site-gateway"
```

HTTP 模式还须验证 site-gateway 读取 secret/gateway-platform-ca 返回 no。用相同检查验证 gateway-probe 读取平台 Secret、两个账号修改许可及跨命名空间写入均返回 no。确认独立日志观察已开启，按原 UID 记录本次创建的每一个对象。探针命令如下。

```sh
kubectl --context "$LAB_CONTEXT" create -f "$PRIVATE_DIR/probe.json"
kubectl --context "$LAB_CONTEXT" -n "$LAB_NS" wait --timeout=120s --for=jsonpath='{.status.phase}'=Succeeded pod/gateway-probe
kubectl --context "$LAB_CONTEXT" -n "$LAB_NS" logs pod/gateway-probe
```

预期为 `outcome=1 reason=0 copy=0`。独立核实原项目登录、仅批准的只读请求、一次真实注销、零上游业务写入、授权及临时认领归零。仅 Pod 成功不能签收。失败时先收集审计和原任务状态，禁止自动重复提交。按 UID 前置条件删除本次探针、停止服务并检查台账和平台残留，再依租约回收专用部署、测试材料和资源。未解释残留、未确认注销及隔离标记须保留调查，不可覆盖、清空或 Expunge。

## 独立日志扫描

获准的独立审计方按同一时间窗口导出八份私有、完整、稳定且不重叠的普通文件。CAPZ 管理器对应 ManagerStatus、ManagerEvents、ManagerLogs、ManagerAudit，Gateway 对应 GatewayStatus、GatewayEvents、GatewayLogs、GatewayAudit。监测每个组件的状态输出、事件、日志和审计。平台与计算节点内部日志不在本次范围内。另在私有管道提供 sensitive 数组与 positive 对象。前者为本次无敏感内容的随机测试标记，后者按八个文件名各指定一个来自实际观察点的独立覆盖标记。每个标记采用 24–128 个字母、数字、下划线或连字符，彼此不同。禁止在采集之后补写标记。扫描机不持有平台写权限。

```sh
python3 -B -m unittest -v test_site.py
python3 -B scan.py "$CAPTURES" < "$MARKERS"
```

扫描复用原生审计的明文和三个偏移的标准 Base64 匹配。仅输出命中块计数，不打印标记或原文。退出 0 为各文件均有阳性覆盖且无敏感标记命中，1 为命中，2 为输入、覆盖或稳定性错误。其他编码、压缩、拆行或缺失窗口必须独立处理。八份输出分别关联同名 Scans 项，不能合并或复用对照。此工具不验证采集端可信性，不生成审批或签收报告。

## 目录权限回归

在 Cloud 隔离构建机准备 Python 3、Go 和 Kubernetes 1.37.0 envtest 组件，从仓库根目录运行 `go test -race -count=2 -run '^TestGatewayRBAC$' ./internal/automation/gateway`。测试应用 deploy.py 渲染的 ServiceAccount、Role 和 RoleBinding，通过临时 API 的客户端证书模拟两个独立 ServiceAccount 主体，核实探针不能读取平台 Secret 或更新许可、服务端不能枚举 Secret、原 Secret 换版后不再登录、注销和待撤销项归零。

本轮两端各两次通过。API Server 和 etcd 为真实进程，平台为合成 HTTPS 上游。未启动 Pod，未验证投射令牌、实际网络策略、真实平台审计或站点准入。

## ZSvirt 管理端现场记录

2026-12-29 在 Cloud 内独立嵌套 ZSvirt 5.2.1.91（API 5.2.1）验证平台原生授权。介质与[前次管理节点实验](../../../docs/acceptance/vip-zsvirt.md)一致。管理节点 1，试用许可有效。本次未向计算节点安装组件。

- 新建 Normal 的初始角色含 127 项策略，其中 19 项含通配符，实例规格读取仍遭拒绝。账号类型与公开版本接口均无法证明权限。
- 站点管理员授予仅包含 QueryAccount、QueryImage、QueryInstanceOffering、QueryL3Network、QueryIpRange、GetRolePolicyActions 的自定义角色并移除初始角色。重新登录后实读 1 个角色、6 项策略、0 个通配符。登录返回原账号 UUID，无用户 UUID。查询自身使用 `q=uuid=<原账号 UUID>`，只返回一条。五项查询和策略读取成功，主机和 VM 查询均返回 HTTP 503，平台码 SYS.1019，错误描述明确表示权限拒绝。不能把其他 503 一律判为权限拒绝。
- 撤权后回查角色绑定为 0。旧会话与再次登录的新会话对上述八项操作均被拒绝，公开版本接口仍返回 200。三个 Normal 会话均注销成功，测试账号已禁用，管理员会话退出。外层实验机为 Destroyed，独占根盘为 Deleted，未执行 Expunge。

本次通过平台原生 API 核验，未通过已部署的 Gateway 转发。站点没有计算节点、主备存储、规格、镜像、L3 或业务 VM。空目录查询成功不能证明完整目录解析、受保护创建、写权限轮换、独立审计或逐机认证。

## Cloud 管理端现场记录

2026-12-29 在 Cloud 内另建独立嵌套管理节点。隔离来宾使用 ZStack-Cloud 5.4.2.296（API 5.4.2），安装器 SHA-256 为 `e993a1b603cc79662c34f3e83c2fbff4c4be7efc57bc700d4f1f0b3deddd79cc`。安装器在 MariaDB 初始化阶段退出，确认产品库不存在后配置本机初始认证，使用产品工具首次部署数据库、配置本机服务并加载随介质提供的有效试用许可。仅验证管理服务。无计算节点、主备存储、镜像、规格、L3、地址范围或业务 VM。

1. 新建 Normal 账号和独立子用户，校验登录返回的账号及用户 UUID。默认 DEFAULT-READ 下四类目录、VM 和主机查询均返回 200 和空集合。移除该策略后，原会话查询遭拒绝。
2. 仅授予 APIQueryImageMsg、APIQueryInstanceOfferingMsg、APIQueryL3NetworkMsg、APIQueryIpRangeMsg 和 APICheckApiPermissionMsg 五项完整类名。新会话四类目录查询均返回 200 和空集合。查询 VM 和主机返回 503 / SYS.1006，VM 错误详情明确为默认拒绝。权限检查接口返回 200，但四项目录与权限检查本身均为 Deny。按单项、五项及附带 VM 查询和创建的七项分别复查，并用项目侧 CLI 交叉核对，均未得到 Allow。严禁以空目录 HTTP 成功放行写入。
3. 解除自定义策略后，旧会话与再次登录的新会话在权限检查、四项目录和 VM、主机查询均被拒绝。三个子用户会话注销返回 200。按原标识移除子用户、策略和测试账号，项目与初始化会话均注销。复查原账号、用户、用户策略绑定、会话、主机和虚机均为 0。

这是原生 API 的负例。没有取得可批准的写入权限，也未完成站点 Gateway 写入和独立日志取证。不能据此推断其他版本的授权行为。

## 真实平台目录回归

在独立 Cloud 构建机上，以隔离的 envtest 管理 API 运行 [TestLiveGatewayCatalog](../../../internal/automation/gateway/live_catalog_test.go)。它使用真实平台登录和目录 API。网关、调用端和测试证书位于同一测试进程，使用回环地址与双向 TLS。测试会在临时管理端创建受限角色、Secret 和目录许可，校验原许可在 Secret 换版后不能继续使用，并核对待撤销台账为空。该测试没有部署 Pod 或应用网络策略，管理侧申请和策略标识由测试提供。

只允许使用管理员核准的专属只读测试身份。分别为两端执行以下步骤。

1. 预先核实网络隔离、平台地址与身份。平台原生 HTTP 会传输可被重用的认证材料。仅在受控私网使用。独立核准目录中的镜像、两项节点规格、网络和完整地址范围。仅向该账号定向共享测试资源。
2. 在仓库根目录构建下列测试程序。从安全管道向其标准输入传送一份不超过 64 KiB 的 JSON。字段见 [liveInput](../../../internal/automation/gateway/live_catalog_test.go) 和 [CatalogQuery](../../../internal/cloud/catalog.go)。`Endpoint` 为私网 HTTP 地址，`AllowInsecureHTTP` 必须为 true，`Catalog` 固定独立核准的目录。其 `Scope.Platform` 取 `cloud` 或 `zsvirt`，`Scope.ConnectionID` 使用带短横线的 UUID。`Credentials` 使用 `accountName`、`password`，Cloud 另需 `userName` 与 `Catalog.UserUUID`，ZSvirt 二者均省略。确认目录可用时省略 ExpectCatalogRejected。撤回定向共享后保持原目录参数，设置 ExpectCatalogRejected 为 true 验证拒绝。两次均要求一次退出读回以及换版后拒绝旧配置。不得通过命令行、环境变量或仓库文件传递凭据。
3. 确认输出中出现该用例的 PASS，跳过不算通过。按独立记录核实平台注销、撤回全部定向共享和临时授权，按原 UUID 回收本轮资源。任何登录或注销结果不明时先独立对账。

```sh
set -eu
umask 077
: "${PRIVATE_DIR:?}" "${KUBEBUILDER_ASSETS:?}"
export KUBEBUILDER_ASSETS
go test -c -tags livegateway -o "$PRIVATE_DIR/catalog.test" ./internal/automation/gateway
cd internal/automation/gateway
CAPZ_LIVE_GATEWAY_READ=1 "$PRIVATE_DIR/catalog.test" -test.v -test.run '^TestLiveGatewayCatalog$'
```

## Cloud 5.7.0 与 ZSvirt 1.2.0 目录实测

2026-12-29 在两套独立嵌套环境以平台 API 报告的版本复核。基线为 CAPZ `35d765f` 加本目录对应的 Gateway 工作树。仅限目录读取。测试专用 VLAN 未挂载到计算集群，独立 Basic L3 配有一个地址范围、DHCP 和 Userdata。镜像、规格与 L3 都是本轮新建并仅定向共享给各自测试账号。

**Cloud 权限检查。** 创建专属 Normal 账号及其子用户，移除 DEFAULT-READ。对照 5.7.0 平台源码 `48a95df9c4`，实际 API 授权由 DefaultAuthorizationBackend 执行，AccountManagerImpl 的 APICheckApiPermission 处理器按完整类名查找 API，随后 Auth 按带类别的动作名称进行策略匹配。两处名称用途不同。

- 只授权完整类名时，四类目录查询可执行，但权限检查的五项均为 Deny。省略 userUuid 结果相同。把 apiNames 简写为 APIQueryImageMsg 返回 HTTP 503 / SYS.1007。
- 保留原策略，另加仅含同五个动作的精确类别策略。检查参数仍使用完整类名，userUuid 为登录回执中的原子用户 UUID。五项均返回 Allow，VM 和主机查询均为 Deny，实际请求均被拒绝（HTTP 503 / SYS.1006）。

| 完整 API 类名与检查参数 | 配套类别动作 |
| --- | --- |
| org.zstack.header.image.APIQueryImageMsg | image:APIQueryImageMsg |
| org.zstack.header.configuration.APIQueryInstanceOfferingMsg | configuration:APIQueryInstanceOfferingMsg |
| org.zstack.header.network.l3.APIQueryL3NetworkMsg | l3Network:APIQueryL3NetworkMsg |
| org.zstack.header.network.l3.APIQueryIpRangeMsg | l3Network:APIQueryIpRangeMsg |
| org.zstack.header.identity.APICheckApiPermissionMsg | identity:APICheckApiPermissionMsg |

**ZSvirt 权限检查。** 新 Normal 账号初始角色包含 122 项策略。替换为单一自定义角色后，实读恰好六项动作，包含上表前四项、APIQueryAccountMsg 和 APIGetRolePolicyActionsMsg，无通配符。核对自身账号唯一，VM 与主机查询均被拒绝（HTTP 503 / SYS.1019）。

**双端结果。** 定向共享前四类目录均为空，共享后按原标识各精确匹配一项。两端均通过上述 Gateway 目录回归，包括 Secret 换版拒绝和待撤销项归零。撤回六项共享后各目录均不可见。解除策略或角色后，旧会话和新登录会话分别拒绝 Cloud 七项、ZSvirt 八项请求。两端各抽验一次平台会话，注销前 valid 为 true，注销后为 false。按 UUID 复查临时账号、子用户、自定义策略或角色、规格、地址范围、L3 和 VLAN 无残留。临时镜像由其创建方独立回收。

**验证边界。** 以上是目录与账号权限验证。Gateway 对每次自建会话独立核销，无需访问计算节点或读取全平台会话库存。真实 VM 创建与生命周期仍需在分端交付旅程中验证。无有效 CAPZ 隔离证明时允许按独立权限查询目录，禁止新建 VM。

## 双端 Gateway 操作授权验收

2026-12-29 在同版本两套嵌套站点，以 `ecdec0b` 加 Gateway 工作树执行。Cloud 构建机使用独立 Kubernetes 1.37 envtest、实际 RBAC、回环 mTLS 和站点 Gateway、双端 SDK 与真实受限主体。每端新建未对其他账号共享的 VLAN、Basic L3、规格及镜像。业务网络挂到测试集群，使用 DHCP 和 Userdata。每台测试 VM 只投递无敏感内容的 cloud-config 标记。没有在宿主机安装组件。

| 观察项 | 结果 |
| --- | --- |
| 目录与撤权 | 两端共享前、共享后、撤销后按原 UUID 分别匹配 0、1、0 项。新旧会话的七项和八项权限拒绝均复验。每个受控会话核验退出，未查全平台会话库存 |
| 授权范围 | Cloud 的专属子用户与 ZSvirt 的独立 Normal 分别核实 12、13 项写入阶段动作，含原目录权限、VM 创建和回收、原件及归属查询、用户和系统标签查询与标签清理。拒绝主机查询。站点策略额外限制原操作、双 UID、机器、资源和载荷 |
| 操作与恢复 | 每端同一申请完成 [17 个场景](evidence_test.go)。目录许可写入、缺 UID、能力失效、日志过期、其他项目、重放、旧授权、读权限清理及已撤销会话均遭拒，拒绝项零平台投递。每端五次实际借用均有唯一注销核验。丢弃已激活响应，保留未决记录，重新打开同一台账并重建调用端后按原关联撤销 |
| 原件与回收 | 真实创建后检查原 VM Running、独享根盘、单 NIC、账号和归属标签。单独签发原件读取与回收，核对 VM Destroyed 和根盘 Deleted。没有 Expunge |
| 信息隔离 | 分端采集 Manager 与 Gateway 的八个观察面，写前、写后均有独立阳性对照且敏感标记命中为零。Gateway 使用实际协议响应、进程日志、events.jsonl 和 Kubernetes Metadata 审计，Manager 使用独立真实协调器、选主和 API，管理器的外部平台会话是合成输入。双端脱敏归档通过 TestGatewayEvidence |

**异步任务。** 两端均遇到平台返回 202 后立即注销、原任务随后返回 ID.1001 的情况。以原任务查到失败并核对无 VM、NIC、卷和标签后，才使用全新请求和操作号。修复后创建、回收与电源操作按原任务有限观察，禁止重发。Cloud 销毁成功回执可以是空对象，须另查原 VM 与独占根盘的 Delay 状态。包括排障在内，共五台临时 VM 按原标识核对进入回收站。启动与停止的 Gateway 异步观察仅经两端合成 SDK 回归。

**边界。** 这次测试使用独立站点探针驱动真实网关。申请和机器绑定由测试预置，跨项目负例使用同一可信调用端提交另一项目范围。故障注入只丢弃激活响应，重启为重建服务与客户端实例。轮换更新同一 Secret 的 resourceVersion 并换发投影，核对旧版拒绝，未更改平台登录密码。未验证真实用户门户、管理集群实际 Pod 网络策略、端到端交付、宿主机内部日志或平台全量会话。原始配置、现场证明和凭据均不随代码分发。
