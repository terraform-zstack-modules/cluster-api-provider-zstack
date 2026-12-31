# 无人值守站点首次配置与双端签收

本文面向受保护管理域的站点管理员和独立签收人。普通申请人只使用[申请示例](../../examples/unattended/README.md)。预演、正式轮和故障演练分别编号。单元测试、临时 API 测试和演练均不能代替正式轮。

## 先确定边界

每个站点使用独立管理面和单个获准租户。先固定双盘、控制器、站点工具、模板、运行时锁和平台版本。准备管理域、租户、Gateway 日志、探针日志四个独立命名空间。启用初始令牌核销还需独立回执空间。首次配置仅用于全新站点，禁止覆盖原登记、地址池、组件状态或日志。已有 v2 站点应先规划迁移和回退。

| 原件 | 由谁提供 | 必须核对 |
| --- | --- | --- |
| 身份和策略 | 管理员 | 租户 Namespace UID、身份 UID、策略 UID 与 generation、凭据 Secret UID 和 resourceVersion、平台服务器版本、网络及项目。以管理 API 的 SelfSubjectReview 确认普通申请人名称和非空 UID。仅含 CN 的客户端证书不足。可参考[临时 API 测试](../../test/release/v03/x509_test.go)中 Kubernetes 的 X509UID 属性。 |
| 平台和权限 | 独立站点网关 | Cloud 采用受限 SubUser 和独立 Account UUID，ZSvirt 采用受限 Normal 主体和端口组。分别复核授权范围、原始任务读取、删除权限、封禁、撤权和会话核销。详见[受限验证](../../test/integration/gateway-grants/SITE.md)。不得给运行账号授予备存导出权限。 |
| 地址与路由 | IPAM 与独立前端管理员 | ExternalTCP 独占单地址，6443 透传，控制服务仅开放给管理器。保留管理器到原控制面私网 6443 的取消路径与 IP SAN。核对独立预留、端口、网络不重叠、路由、网卡归属和其他发布者。平台无 EIP 时采用独立前端网络路由。 |
| 材料和维护 | 发布与安全审核人 | 按[镜像目录](../images/node-catalog.md)复核两角色报告、镜像导入、规格、配额、CIDR、Calico 物料、允许的停启、标签删除、撤销、独占根盘与 Delay 保留期。平台和 SDK 版本须与现场一致。管理器与 Gateway 的 Status、Events、Logs、Audit 分别有阳性对照且无敏感泄露。 |
| 可信通道 | 站点管理员 | Gateway 与前端各有独立 mTLS 身份。管理 API 使用固定 IPv4 加 6443、CA 原始文件摘要和 kube-system UID。平台默认 HTTPS，若受保护身份显式批准明文 HTTP，只可在受控网络使用固定私网 IPv4 加端口，CA 信息留空。HTTP 缺少传输机密性和端点认证，不得用于 Kubernetes 或站点控制服务。 |

## 独立站点工具包

在受信的发行工作树和已锁定工具链中构建工具包。使用 Python 3.11 或以上、PyYAML 与 cryptography。包中不放现场配置、证书或密钥。

```sh
umask 077
python3 -B test/release/v03/site_tools.py "$NEW_TAR"
python3 -B test/release/v03/site_tools.py --verify "$NEW_TAR"
```

两次输出的 sha256 摘要（含 `sha256:` 前缀）必须与独立批准的签收索引 `Index.Tools` 一致。签收人核验后，才可将工具包解到独占空目录。命令为 `bin/{site,revoke,reader,candidate}`，Python 和角色模板沿用源码相对路径。下文渲染命令在解包目录内运行。

## 渲染与启用

1. 先创建受保护身份、策略和命名空间。专用账号和绑定可由下文 roles.py 一次生成，也可由管理员按照[角色表和配置卷](../../config/automation/README.md)绑定权限。普通用户只获得租户内的申请权限。专用提交和扩缩账号分离，各自使用短期令牌。将站点审核的公开元数据在受保护目录内编码为 [input](../../test/release/v03/site/main.go)。严格 JSON、UTC 时间，拒绝未知字段和重复字段。Identity 和 Policy 使用对象 spec。Enrollment 固定原账号、申请人、凭据及策略的版本。Profile 的 controlPlane 和 workers 各自使用 offering 和 rootDiskGiB。指定规格时不再填写 cpu、memoryBytes，两者实际数值保留在规格核准证据中。仅在交付校验允许内联配置时使用内联字段。inventory 使用发行包的 templates/addons/cni/lock.json。渲染器先按预演申请复用交付资源校验，不会创建申请、占用配额或签发 UID。Profile 使用[审批结构](../../internal/automation/approval/resolver.go)，LogJSON 为保留末尾换行的原始报告字符串。报告摘要须与 Profile 和独立许可一致。Guest.Subject 按站点固定身份，Window 预批独立时间和细分权限，三 UID 绑定留空。不能预填未来申请、集群、Machine、VM 或节点 ID。Ownership 来自独立实测。ListenerSHA256 为管理器访问前端的客户端叶证书 DER 摘要，GatewaySPKI 为服务器公钥摘要，两者均为小写十六进制。CallerSPKI 为调用 Gateway 的客户端公钥摘要，含 sha256: 前缀。

2. 在受信构建机解包目录运行。预先从独立审批渠道取得输入摘要。先核对目标管理上下文与权限，只在新站点使用 create。若部分创建失败，保留原 UID 对账，不能重置已有对象。

```sh
umask 077
bin/site "$APPROVED" "$EXPECTED_SHA" "$NEW_BOOT"
kubectl --context "$MANAGEMENT" create --dry-run=server -f "$NEW_BOOT"
kubectl --context "$MANAGEMENT" create -f "$NEW_BOOT"
bin/site "$APPROVED" "$EXPECTED_SHA" "$NEW_RUNTIME" "$PINS" "$EXPECTED_PINS_SHA"
```

PINS 是按 Kind/namespace/name 到真实 UID 的 JSON 对象。覆盖 NEW_BOOT 的所有 ConfigMap、Secret 和租户内两个专用 ServiceAccount。使用创建回执或单独读取 PartialObjectMetadata，不导出 Secret 正文。独立核对这些绑定后再签收 PINS 摘要。禁止以同名替代原 UID。

3. 在配置有效期内按下表启用独立进程。密钥、账号、日志和授权卷均不入库，不挂载到租户工作节点，不在 Cloud 或 ZSvirt 计算节点安装额外服务。

| 文件 | 进程与启动要求 |
| --- | --- |
| issuer.json | 按[签发器](../../internal/automation/orchestrator/issuer/README.md)部署 site-gateway，设置 CAPZ_GATEWAY_ISSUER_ONLY=1。以只读整卷挂载登记到 /etc/capz/registration.json，不能使用 subPath。按原操作和实际 Machine 动态派生许可。 |
| gateway.json | 独立 site-gateway 读取 stdin，或设置 CAPZ_MOUNTED_CONFIG=1 挂载为 /config/config.json。以 Pod IP 注入 CAPZ_GATEWAY_POD_IP，监听 8443。单实例独占 /state/ledger，/tls 内提供 client-ca.crt、tls.crt 和 tls.key。仅允许读取固定凭据及许可，单独写入受保护成员证据。目录专用模式禁止写入，不能用于交付。 |
| listener.json | 以独立前端账号运行 site-listener observed，按[库存模式](../../cmd/site-listener/README.md)配置控制证书、专用网络接口、持久目录和一次性 bootstrap.ready。核对库存已由监听器实际发布，独立占用证明不得由监听器自签。 |
| revoke.json | 只在专用新工作集群的初始令牌空间获批时生成。用独立身份执行下节的核销。 |
| site.json | 启用管理器前核对材料、配置、Gateway 和前端 mTLS、两个账号的令牌及权限。按[配置说明](../../config/automation/README.md)使用受保护的完整卷并保持选主。 |

### 受限双租户预演

以下辅助程序面向隔离的单节点管理机。先在受信构建机确定管理实例的原始 kube-system UID（SystemUID）、Server 裸 IPv4、Namespace、Gateway 服务私网固定 IPv4、Listener 控制私网 IPv4，并按这些字段建立独立批准的 META 文件。KCTL 指向站点指定的可执行文件，它把参数原样交给该管理机上的 kubectl，保留 stdin，不能打印请求正文或泄露管理凭据。不要从待验证的令牌推断目标管理机。

1. [身份工具](../../test/release/v03/site/credentials.py)的 propose 模式每个平台只使用一次。审批方在管理实例之外固定 SUBJECTS 文件摘要以及 PlanOwner，后续每轮使用原主体、新目录和新密钥。GATEWAY 和 LISTENER 分别取已核验的 META 中两个地址。证书与令牌只在私有目录或内存中传递。

```sh
S=test/release/v03/site
python3 "$S/credentials.py" propose "$SUBJECTS"
# 独立批准两名主体后，每轮生成全新密钥和签名请求
python3 "$S/credentials.py" "$FRESH" "$GATEWAY" "$LISTENER" "$SUBJECTS" "$SUBJECTS_SHA"
```

**K3s 短期身份签发。** 管理盘实测中，两份已审批的 CSR 同时包含 CN 和 X509UID，但 Kubernetes 内置 kube-apiserver-client 签发出的证书仅有 CN，SelfSubjectReview 也未返回 uid。不能用 CN 代替 UID，不能从申请内容补填 UID。正式启用前必须验证实际签发链。

可由管理域内受信签发方单独验证 FRESH 目录的 owner.csr.json、foreign.csr.json，并在受保护的管理机内签发。仅接收审批方独立锁定的两份请求。逐项核对请求 DER 摘要、签名、原公钥、原 CN、X509UID（主题属性 OID 1.3.6.1.4.1.57683.2）和用途。拒绝附加组、扩展、其他主体和重复签发。签发时保留原始主题，限短期 clientAuth 终端证书，不授予 CA 能力。CA 私钥不得出机、挂载到工作负载或进入日志。只将两张公开 PEM 证书作为 FRESH/owner.crt、FRESH/foreign.crt 返回。独立签发是站点初始化步骤，后续业务申请不逐机发证。正式站点用以下命令核对原签名请求、公钥、有效期与实际 SSR。

```sh
python3 "$S/enroll.py" "$KCTL" "$FRESH" "$META" "$META_SHA" "$SUBJECTS" "$SUBJECTS_SHA" external
```

独立的双租户预演使用演练后即销毁的全新管理实例。先由管理员审核并创建 TENANT_ROLES 中的两个命名空间与角色。使用相同的受保护签发流程，以下最后一条命令替代上面的 external。预演账号只读指定公有 CA 和系统命名空间，无签发和审批权限。工具按实际身份执行 14 条 SelfSubjectAccessReview，记录本租户创建与读取、跨租户拒绝及凭据拒绝。该检查不代表实际提交业务申请或下载成功。演练后回收完整实例和私有目录。

```sh
python3 "$S/roles.py" "$SUBJECTS" "$SUBJECTS_SHA" tenants > "$TENANT_ROLES"
# 管理员审核并创建独立租户和角色后运行
python3 "$S/enroll.py" "$KCTL" "$FRESH" "$META" "$META_SHA" "$SUBJECTS" "$SUBJECTS_SHA" preflight-external
```

再用每名主体针对各自租户和对方租户分别提交一次 `dryRun=All`。采用申请样例，把 identityRef 和 policyRef 改为确认不存在的测试名称。预期本租户由已启用的准入 Webhook 返回 403 和 `cluster request denied`，随后按名查询应为 404。跨租户应由 RBAC 返回 403 且注明用户无权创建申请。Webhook 未启用、不可达或普通校验报错都不能算作通过。

在本版管理盘的两次独立 K3s 预演中，第一轮验证了内置签发器的 UID 丢失拒绝。专用无业务权限的服务账号两次签发不同的短期令牌并通过身份自检，按原 UID 删除该账号后两枚令牌均返回 401。第二轮采用独立审核的 30 分钟证书，两名主体的名称、UID 和组均准确匹配。14 项自省中 4 项授权、10 项拒绝，4 次试提交均由预期的准入或授权环节拒绝。以上仅验证管理侧，仍须在两端实际登记后分别核查缺功能证据的拒绝、成功交付和回收。

仅对经实测保留 X509UID 的 Kubernetes CSR 签发器，预演可替换为先执行 preflight-submit、经独立审核后再执行 preflight-check。两条命令均替换上例末尾的 preflight-external 参数。审核端需额外验证原 CSR UID 和 resourceVersion。签发器丢失 X509UID、认证附有额外组或身份冲突时停止并回收，禁止继续部署。

正式部署时，从 FRESH/identity.json 取公钥指纹和申请人身份，独立核准站点输入，执行上文首次渲染。在创建受保护对象前，按既有部署读取 MANAGER_SA。下例用本轮精确的 REQUEST_NAME 固定只读范围。采用渲染的绑定时不用再手动创建同一组角色。授予新身份和执行补丁前均需复核目标域、凭据 UID、镜像、模板及实际权限。

```sh
python3 "$S/roles.py" "$APPROVED" "$EXPECTED_SHA" "$MANAGER_SA" "$REQUEST_NAME" > "$BINDINGS"
"$KCTL" create --dry-run=server -f - < "$BINDINGS"
"$KCTL" create -f - < "$BINDINGS"
```

2. 完成 PINS 与 NEW_RUNTIME 渲染。将批准发行包的 templates/cluster-template.yaml 与 templates/addons/cni/runtime-lock.json 分别复制至 NEW_RUNTIME/template.yaml 与 NEW_RUNTIME/runtime.json。再次用同轮 FRESH 运行以下命令，读取真实 SA UID。下载端和观察端各自独占 0700 目录。独立观察账号仅限独占租户内 list/watch ZStackMachine、读取指定申请及策略和身份、核对系统 UID。独占 ProbeJournal 域仅允许 get ConfigMap，探针记录名按原 Cluster UID 核算。管理域只读 capz-member-evidence，list/watch 必须带 fieldSelector=metadata.name=capz-member-evidence，另核验 GatewayEvidenceUID。发放令牌前逐项验证越权读取、无选择器和写权限均被拒绝。不要将这两个目录分发给申请人。

```sh
python3 "$S/enroll.py" "$KCTL" "$FRESH" "$META" "$META_SHA" "$SUBJECTS" "$SUBJECTS_SHA" "$NEW_RUNTIME" "$READER" "$OBSERVER"
python3 "$S/rotate.py" "$KCTL" "$FRESH" "$META" "$META_SHA" "$NEW_RUNTIME/site.json" "$SITE_SHA" "$LOAN"
```

首次 rotate 创建 capz-automation-actors。后续轮换使用全新 LOAN 目录，并在参数末尾附上一轮 receipt.json 路径和独立核实的摘要。核对原 SA，按原 Secret UID 和版本一次替换两枚短期令牌。仅将 LOAN/token 通过站点受保护通道原子投递至前端独立 SA 的 token 文件。不得将其分给其他进程。首次签发和每次轮换均用 SSR 核实令牌。签发要求 30 分钟，有效时长必须超过 10 分钟，站点应在 10 分钟内重新核实并轮换。读端令牌按需使用新目录重新签发。用户证书最长两小时，过期不可继续。证书丢失、原资源版本不明、响应丢失或过期需先隔离并按原 UID 对账，不能回退到管理凭据。

3. 对照受保护部署的原镜像全摘要和独占 Linux 管理机的 kubernetes.io/hostname 选择节点。只读检查管理盘 /opt/capz/zstack/automation/site-gateway，并在管理盘外独立锁定核销程序后将其预置于临时实例 /opt/capz-site/revoke。为 65532:65532 创建专属 0700 目录 /var/lib/capz-site/ledger。预建受保护 Secret capz-site-issuer-config、capz-site-gateway-config、capz-initial-revoker-config，分别只放对应 JSON，键为 config.json。未启用核销时省略最后一项。capz-site-gateway-tls 对应 FRESH/gateway 三个文件，capz-automation-site 使用 FRESH/clients、management.ca 与 site.json，capz-automation-materials 使用上述模板和运行时清单。前端使用 FRESH/listener，禁止将服务端私钥交给管理器。

```sh
python3 "$S/pods.py" "$NEW_RUNTIME" "$NODE" "$MANAGER_IMAGE" > "$PODS"
"$KCTL" create --dry-run=server -f - < "$PODS"
"$KCTL" create -f - < "$PODS"
```

该模式需要管理域允许限定的 hostPath，禁止给租户授权。网关与核销程序通过独立挂载进入容器，只有网关可以写自己独占的事务目录。核对实际 TLS 路由、前端库存与授权签发后再启用管理器补丁。以原租户执行申请、扩缩、受限读取及删除，另一个独立租户对同一对象须被拒绝。[reader](../../test/release/v03/reader/main.go)从 stdin 接收 AccessRequest，参数为 READER 绝对路径及 owner 或 foreign，文件描述符 3 必须是 0600 只追加写审计。标准输出只能连接受保护的调用方。跨租户拒绝须为退出码 3 且无正文，退出码 1 属于无法核实。

管理 K3s 实例每轮重建。受保护登记只接受本轮真实身份 UID。验收层用 seal.Connection.ID 对平台、原端点、项目和账号 UUID 的有序 JSON 数组计算稳定摘要，并独立核实本轮身份与策略 UID 未复用。撤销后清理本轮 CSR、短期凭据、角色绑定、前端进程和专属实例，保留不可变审计和脱敏回执。删除 CSR 不会撤销已签发客户端证书，必须撤销绑定并彻底隔离和回收原管理实例。

## 首次引导令牌

优先等待控制器自然清理。短期加入令牌和初始令牌的寿命不同。若需要提前核销，预先签收整个新集群专用引导令牌空间，排除其他写入者。Initial 中核准独立 Journal、Opens、Closes、ExclusiveNewClusters、AllowInitialRevocation 和类型 bootstrap.kubernetes.io/token。集群共享、已交付或不能证明初始来源时禁用此项。托管字段只能辅助识别来源，不能替代事先的独占证明。

将[核销角色](../../examples/unattended/revoke-rbac.yaml)的四个命名空间及策略名换成批准值。每个 Role 在自身命名空间用 RoleBinding 单独授权给同一个管理域独立核销 SA。ClusterRole 仅用 ClusterRoleBinding 授予该 SA。不得绑定给 Provider、申请人或 Gateway。在站点隔离进程中运行已锁定的 `go build -o revoke ./test/release/v03/revoke` 产物并从 stdin 提供 revoke.json，挂载同一只读登记及短期管理 API 凭证。

守护进程只处理第一代、未删除且等待清理的原申请。核验站点、原租约、七对象回执、KCP、管理与工作集群 UID、未完成维护的历史。原 KCP 身份仅引导临时 SA、限定角色与短期令牌并清理。两次核对原机器属主链、Gateway 创建回执、ProviderID、NodeRef、Node UID、Ready、BootID 和新鲜 Lease。按类型仅请求元数据。只有唯一符合初始创建窗口、格式和来源的原令牌才能用名称、UID 和资源版本前置条件删除。重新读回零结果后写不可变摘要回执。扩容等待加入令牌自然失效。Provider 自始至终只核对元数据是否为空。

Kubernetes RBAC 无法限制 list 只能返回元数据。隔离核销进程、凭据和审计输出，禁止复用该权限。出现 InitialTokenRetirementPending 时先检查是否仍有加入令牌、过期授权、节点失联或来源不明。异常退出需按原创建审计与 UID 核查临时 SA 和关联角色，不凭名称前缀批删。禁止手动补写回执。

## 镜像读回、预演与冻结

- 仅对本轮新建并独占的镜像，先核对原镜像与备存 UUID、就绪状态、虚拟容量和无既有导出。由独立签收身份调用 ExportImageFromBackupStorage，选择 qcow2，按原任务观察。用受保护管道把 Platform、ImageID、BackupStorageID、Source、VirtualBytes、URL 和独立预批的 Origin 传给 `python3 test/release/v03/readback/compare.py "$READ_ONLY_SOURCE"`。只在受控 Cloud 构建机执行，保持 qemu-img 和临时目录可信。仅固定内网来源，不转发 API 凭据或跟随重定向。源与导出逐一计算 SHA-256，编码变化时要求相同虚拟容量且 qemu-img compare 逐块一致。无论成功失败都须核对原导出后调用 DeleteExportedImageFromBackupStorage，确认原镜像仍为 Ready 且导出字段已清空。未决任务或清理失败不予签收。
- 独立租户分别预演普通申请、跨租户拒绝、缺授权和缺证据拒绝、原申请删除和完整回收。对照管理与平台审计逐 UID 核对，保留回收站与保留期限，不做 Expunge。导出地址、原始日志和凭据不得进入公开记录。
- 私有归档按 SHA-256 小写十六进制命名普通文件。按[索引](../../test/release/v03/seal/index.go)建立两端的 Import、Readback、Rehearsal 及 Index。Readback 保留比较程序的原始输出，Import 同时引用该摘要与撤销核验，Rehearsal 关联独立现场归档。先由签收人审查事实来源，不能仅凭摘要或布尔值认定实测。运行以下命令生成不可覆盖的新提案。批准方另行复算并签收，不能将命令输出自动视为批准。

```sh
bin/candidate freeze "$ARCHIVE" "$PROPOSAL" "$NEW_INDEX"
bin/candidate verify "$ARCHIVE" "$NEW_INDEX" "$APPROVED_INDEX_SHA"
```

正式轮须在授权窗口内匹配站点、双盘、模板与独立批准摘要。改动任一材料都要重新审批和预演。退出前核对日志、审批撤回、原平台会话注销、原 VM 与根盘、成员摘除及地址释放。未确认时保持隔离并保留原账本与终结器。
