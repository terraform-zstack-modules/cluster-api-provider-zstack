# 站点 Gateway 短时操作授权

已有 [v2 登记](../../../internal/registration/README.md) 和 [租户隔离验收](../../../docs/acceptance/tenant-isolation.md) 规定数据面必须限制项目、动作与资源归属。[站点服务](../../../cmd/site-gateway/main.go)在管理网络独立运行，按 `capz.gateway/v1` 签发、消费、撤销短授权，并通过两套平台适配器提交受限操作。受限账号目录、撤权与注销验证见 [SITE](SITE.md)。完整真实 VM 写入、交付与回收由分端旅程验证。不得以合成服务、管理员直连或事后补授权替代。计算节点无需部署任何组件。

## 接入条件

- 站点独立固定调用方、管理命名空间、身份与资源策略、账号和常规 SDK Gateway。Cloud 仅用已隔离的受限子用户，PrincipalUUID 必须与账号不同。ZSvirt 必须使用专属 Normal 账号，PrincipalUUID 与账号相同。给签发控制面单独配置 HTTPS 服务 URL、独立信任根、公钥 SPKI SHA-256 和专用 ClientAuth 证书。CA、客户端私钥和平台登录材料不能放入业务集群或本目录。
- [Client.With](../../../internal/automation/gateway/client.go) 按动作借用一次授权。[Resolve](../../../internal/automation/gateway/policy.go) 必须从管理 API 和受保护记录独立核实真实调用者、原 Request UID、17.1 SiteBinding、项目、策略代次、CredentialResourceVersion、当前平台主体、实授能力和有效期。不得从传入 Target 反推许可。CreateVM 另核验网络、镜像、配置、版本和当前 CAPZ 管理器和 Gateway 日志隔离记录，提交已独立验证的摘要和有效期。首次解析、签发后和激活后每次都重读同一授权，不接受自动换绑。
- ResolveCatalog 只能查申请所在项目，禁止附带机器。取得 Cluster 与基础设施双 UID 后才可凭原 Machine 和创建绑定派生逐机动作。ReadOriginal 通过 ReadOf 指明原操作，可仅按原绑定对账或绑定原任务号。读取、撤除原 tag、停机、开机和 Delay 回收各自单独授权。维护许可、原 tag、根盘专属关系及当前取消状态由受信签发端逐项核对，不能由新建权限推导。策略失效后只允许按独立回收授权继续清理或回查。

## 受保护写入与重启

1. [Store](../../../internal/automation/gateway/journal.go) 使用直连管理 API 和独立受保护命名空间。通过 RBAC 和准入只允许控制器创建不可变操作认领，禁止业务主体读写。控制器仅能删除已核对、已撤销的临时关联项。创建、取得、列举和条件删除 ConfigMap 的权限须在站点完成配置。认领项只含目标摘要与非凭据关联 ID，按保留策略独立归档。不得在重启或轮转时清除。
2. 默认无服务地址。[签发端协议](../../../internal/automation/gateway/issuer.go) 使用 TLS 1.3 双向认证，在已批准 URL 每次 POST 一个严格 JSON 对象。Issue 请求包含站点关联 Ref、随机 Nonce、完整单动作 Proposal 及最迟截止时间。服务端独立核实权限，只登记 Pending。客户端先持久化临时关联，写操作在 Activate 前另按稳定站点和原操作 ID 认领，创建时再按 VM UUID 认领。任一冲突即停止。授权最长 60 秒，受当前策略及日志证明有效期约束。
3. 应答原样关联版本、方法、Ref 与 Nonce，Issue、Activate 另以 Go json.Marshal 编码的 Proposal 计算小写 SHA-256。Pending、Active 对应活跃数 0、1。只有 Activate 通过、授权重读一致时才调用一次 Dispatch。[Client.Execute](../../../internal/automation/gateway/proxy.go) 通过相同的 mTLS 服务关联 Ref。服务端校验真实主体、授权代次、目标、网络及完整载荷摘要，首次执行尝试即作废本次授权，只向固定 SDK 适配器转发。Ref 仅作关联，不可作为持有即授权的令牌。签发端和数据面必须在撤权或轮转时使旧许可失效，不能依赖客户端回调保证上游隔离。
4. 未知激活或投递结果只查原件。即使调用者取消，也用独立的 8 秒预算执行 Revoke 和 Inspect，二者均须报告 Revoked 且零活跃。签发端对未知 Ref 也应记录不可再次激活的撤销结果。失败保留 GatewayRevocationPending，停止该站点新写。新控制器独占现场后先调用 Store.Pending 并对每项 Client.Recover，逐项核实归零后才恢复服务。不得以恢复为由重新投递原写入。


平台适配器按每次借用发起新登录。执行退出后通过相同受信连接查询原会话有效性，只有明确返回 valid=false 且 ExitReadback 审计持久化才确认核销。回查不携带原登录头，审计仅用授权关联摘要，不存会话标识或回查地址。登录回执不明、注销失败或读回不明均保留隔离标记，不能靠租约过期消除。平台全量会话和内部日志另作加强取证，不替代 CAPZ 自有会话跟踪。

**在途续期。** 首次签发必须匹配当前许可。后续激活、转发和执行前仍读取实时许可。仅当同一许可的 ValidUntil 延长且其余字段完全一致时，原操作可以在原截止时间内继续。不得延长已签授权、复活过期授权或沿用已轮转的凭据。缩短有效期、变更审批或日志证据都必须拒绝。

**创建未派发。** Gateway 只在两种情况下返回 ErrCreateNotDispatched。本次 CreateVM 在 Begin 前被本地授权解析器明确拒绝且上下文仍有效，或已登记临时关联、在调用 Claim 前终止，且 Revoke、Inspect 和 Finish 均成功。计算层只接受原始错误与空结果的组合。普通拒绝、包装错误、冲突结果、认领写入失败或注销不明都不能据此解除创建认领。不得用事后的空库存推断没有派发。

**异步结果。** 收到 Accepted 后，Gateway 在原会话内每 250 毫秒查询一次原任务，每次重查授权。Cloud 创建 VM 最多观察 8 秒，ZSvirt 创建 VM 以及两端的回收、开机和停机最多观察 5 秒。若授权提前失效或上层期限先到，停止观察。保留原任务号，无法确认时按原件查证，禁止重发或跟随回执 URL。执行请求的响应头等待上限仍为 15 秒，借用上限仍为 60 秒，会话退出有独立清理预算。开关机完成后仍应取得独立 ReadOriginal 许可复查原 VM 的运行状态。

Cloud 创建仍为 Accepted 时，计算适配器按固定 UID 读取受保护回执，核对创建操作、任务号、站点、成员及资源绑定。匹配后仅用新的 ReadOriginal 许可查询一次原 VM，最多 15 秒且受上层期限限制。创建前的能力检查不能用于这次查证。Gateway 仍需从平台核实原 VM、启动标签和根盘，调用方始终保留 Accepted 回执，未确认的结果留待后续调谐。

## 站点部署与预检

隔离集群仅做目录预检时，使用[专用清单和独立日志验收步骤](SITE.md)。清单在服务端与调用端均强制 CatalogOnly。平台登录回执丢失时同样隔离，不能断言无残留会话。

在管理侧构建 Linux 程序。服务端和调用端必须使用**不同的管理集群 ServiceAccount** 与证书。以不带参数的命令启动站点独占实例。每次只在调用端选择一个动作，标准输入从受保护配置管道提供，勿把密钥、请求或原材料写到命令行或普通日志。

```sh
CGO_ENABLED=0 go build -trimpath -buildvcs=false -o site-gateway ./cmd/site-gateway
./site-gateway < "$SERVER_CONFIG"
./site-gateway probe < "$CATALOG_CONFIG"
./site-gateway execute < "$ACTION_CONFIG"
./site-gateway recover < "$RECOVERY_CONFIG"
```

- 配置采用 [config](../../../cmd/site-gateway/main.go) 严格 JSON。服务端 `Listen` 仅限内网或回环 IP 和端口，固定路径 `/issuer`。配置 `ClientCA`、`Certificate` 和 `Key` 为对端专用 CA、本端证书及私钥的挂载路径。CallerSPKI 为客户端叶证书公钥 SPKI 的 sha256: 前缀小写摘要。禁用 TLS 会话恢复和 HTTP 连接复用。限制管理网络来源和服务出口，禁止租户访问平台 API 或取得平台会话。
- `StateDirectory` 为独占、可持久化的 0700 目录，须支持文件锁、独占创建及 fsync。每个站点持续使用同一目录，禁止多副本共享不同状态卷。签发前持久化 Ref 墓碑，写入前另按操作 ID 与创建 VM UUID 认领。重启作废内存会话。若注销未确认或进程在平台调用期间退出，保留 platform-session 隔离标记，拒绝继续服务。站点管理员独立对账平台登录、操作回执及注销后方可解除隔离。禁止清空状态卷恢复。events.jsonl 仅含时间、白名单方法名、关联摘要与决策，Dispatch 表示准备尝试，不证明上游成功。
- [Platform](../../../internal/automation/gateway/platform.go) 固定 Site、PolicyName、PolicyUID、Access、Catalog、MaxBootstrapBytes 和 ProtectedBindings。Access 固定管理命名空间的平台登录 Secret（键 credentials）、CredentialUID 与 CredentialVersion。Registration 固定受保护的 Endpoint、Scope、Tenant 和独立验证结果。Catalog 指定版本、账号、镜像、架构、虚拟尺寸、两角色规格及完整 L3 地址段。Cloud 的 UserUUID 固定为原子用户，ZSvirt 登录使用专用 Normal，目录核验时 UserUUID 留空。
- 默认采用 HTTPS，另以 `Platform.Access.Registration.CA`、`Platform.Access.CAUID` 和 `Platform.Access.CAVersion` 固定平台 CA Secret（键 ca.crt）。仅在受控隔离网内，管理员可在严格区分大小写的网关配置中显式设置 `Platform.Access.Registration.AllowInsecureHTTP` 为布尔值 true，`Endpoint` 使用固定的 RFC 1918 IPv4 和显式端口，例如 `http://10.1.0.30:8080`。此时省略上述 CA、CAUID 和 CAVersion。平台凭据和会话可能被链路观察者读取或篡改，禁止在不可信网络启用。此开关仅影响平台连接，网关调用仍要求双向 TLS 和 SPKI 核验。
- 由独立受信的管理侧授权源按实际申请、双 UID 绑定、策略代次、维护窗口、消费证据、日志审批及删除保护生成同命名空间 ConfigMap。绑定对象 UID，`data["permits.json"]` 为 [Permit](../../../internal/automation/gateway/server.go) 数组。每个目标至多一项，明确 Authorization、NetworkID、ImageID 与 PayloadSHA256。后者由授权源从**独立批准的计划和原始引导数据**重建 Command 后调用 Digest 产生，禁止采信调用者提交的摘要。ConfigMap 不存原始引导内容或密钥。撤权须及时移除投影，轮转同时替换访问配置和绑定版本，保留原操作认领。此服务不替代独立授权源或自动审批控制器。
- 服务端管理权限限于 get 许可投影、登录 Secret 与 HTTPS 模式下的平台 CA Secret。调用端只需 get 许可投影，以及单独受保护命名空间中的认领权限。调用端配置另含 [Probe](../../../cmd/site-gateway/probe.go)，指定 URL、ServerSPKI、JournalNamespace 和 Command。probe 只接受 ResolveCatalog，平台侧只读核对受保护目录。execute 可以产生真实平台写入，必须先完成本次专项授权和回收准备。recover 只能在独占恢复时撤销未清会话。返回非零或 Unknown 时只按原操作读回，不得重发写入。
- 目录只需登录、注销、版本、镜像、规格、L3 和地址段读取，ZSvirt 另核实自身账号类型与状态。逐机操作复用 [v2 角色的实授 API 检查](../../../internal/registration/gateway.go)，停启时额外核实对应单动作 API。目录、双侧撤除、维护与回收分别授权。原始处置回执、根盘专属和 Delay 策略必须由站点授权源独立核实，代理再次检查 VM 与根盘。标签删除必须另发 ReadOriginal 核对；不能把提交成功当成清除。无可轮询任务时保持原绑定走只读查询。

## 合成联调

`go test -count=1 -v -run 'Test(SDKGateway|ConsumeOnce|Quarantine)$' ./internal/automation/gateway` 在隔离回环网络验证 TLS 1.3 签发与消费、凭据变更、载荷篡改、跨重启拒绝、注销不明隔离。两种平台各执行两次受限目录查询、一次带引导的创建，重放不增加写入，三次登录均须注销。真实客户端、服务端与 SDK 会话代码参与，管理 API 为内存替身，平台 HTTP 上游为合成响应。不能以此证明站点角色授权、真实会话归零或无人值守旅程。

## 双平台交付旅程的实测与回放

现场执行者应分别使用 Cloud 内独占项目及隔离的嵌套 ZSvirt，预先批准本次两个测试主体、原 VM 和操作边界，开启 CAPZ 管理器与 Gateway 的独立观察。只使用现场专属资源。不得对普通业务对象做越权试验。删除保护和审计应覆盖测试结束后的会话与资源回收。

将两端材料按 cloud、zsvirt 排列，严格遵循 [target、report 和 stages](evidence_test.go) 的 Go JSON 字段。目标与报告分别归档成 targets.json 和 reports.json。两文件及目录不得向同组和其他用户开放，文件各限 1 MiB。使用独立批准的原始文件摘要。报告内 TargetSHA256 是对应单条 target 按 Go json.Marshal 的小写 SHA-256。其他标识均为使用现场独立密钥按字段域隔离的 64 位小写十六进制 HMAC-SHA256 化名。版本、UTC 时间和固定枚举保留明文。

- 17 个场景按 stages 顺序记录。Operation 和 VM 始终指原创建意图及其对象。Lease 是本次独立关联 ID，拒绝样例按表关联原租约。用 GatewayAudit 关联授权决策，DispatchAudit 独立关联适配器调用区间。本地拒绝须证明零上游写入。每次 Allowed 关联唯一的 ExitReadback，其余不填。CAPZSessions 绑定本次自有会话清单，未知登录不得计零。不同端、不同场景的审计记录不能共用。
- 核对请求级读、缺双 UID、未验证能力、日志证据过期、跨租户、合法创建、重放、轮换与旧凭据拒绝。丢失激活回执时保留 Unknown 与未知会话数，重启后通过新控制器和原关联撤销并确认零活跃，再演示独立回查、禁止用读权限清理、单独清理授权及撤销拒绝。每项除上述未知点外均需显式写入零剩余会话。
- 最终核对两端 CAPZ 自建会话逐项注销读回、临时授权、VM 与根盘 Delay 回收和保留物。分开扫描 Manager 和 Gateway 的 Status、Logs、Events、Audit，独立保存阳性对照及零泄露证据。原始凭据与日志不进入回放输入。

```sh
go test -count=1 ./internal/automation/gateway
go test -count=1 -run '^TestSynthetic$' ./test/integration/gateway-grants
CAPZ_GRANT_DIR="$PRIVATE_DIR" CAPZ_GRANT_TARGET_SHA256="$TARGET_PIN" \
  CAPZ_GRANT_EVIDENCE_SHA256="$REPORT_PIN" \
  go test -v -count=1 -run '^TestGatewayEvidence$' ./test/integration/gateway-grants
```

前两项是受控 TLS、模拟管理 API 与合成证据验证。第三项只回放真实归档，不连接现场。需见双端子测试均 PASS，跳过不算通过。采集真实性和审计完整性须由现场独立核验。
