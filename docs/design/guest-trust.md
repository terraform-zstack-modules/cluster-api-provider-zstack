# 逐机观测协议 capz.guest/v1

管理端通过 [nodeverify.Client.Collect](../../internal/automation/nodeverify/client.go) 主动采集。普通交付选择 RegisteredNode。PinnedNode 与 HostWitness 仅供已有独立可信通道的站点显式选择。所有模式都要求工作节点已注册，任何失败都禁止切换模式或复用其他模式的结果。正常返回表示获得了本次逐机读数，任一侧仍可读时必须继续阻塞清理。接口不签发停启、隔离或删除权限，保留 [v2 逐机证据](../../internal/registration/README.md) 的授权和观测两路来源。

## 两种模式共用的前置核验

1. 每个站点作用域复用一个 Client。Resolve 由受保护的授权端实现，独立取得已批准申请、原创建操作、原提交任务 ID、同一操作的 Completed 回执、原账户和 tag、部署版本、工作集群 kube-system UID、Node UID、BootID、访问方式、完整可见性、当前策略与凭据代次及截止时间。不得从待验证响应、可变状态或当前回执反填原任务号。同步完成时原记录明确无异步任务才可同时为空，异步 Cloud 任务号为 32 位小写十六进制，ZSvirt 任务号等于操作 ID。每次迁移、重附着、重启或轮换都须使旧代次失效。
2. 在挑战前后通过非缓存管理 API 检查 ZStackMachine、Machine、Cluster、ZStackCluster、受保护实例绑定和带终结器的 Claimed 日志，原始操作、机型参数、网络、镜像、连接 Secret 名、引导 Secret UID、resourceVersion 和通道逐项一致。同集群有其他 Machine 声明相同 ProviderID 或 NodeRef 即拒绝，旧的 Node UID 注解不能覆盖冲突。
3. Open 借出本次专用连接池、独立认证的工作集群客户端及单次会话。基础权限包括读取 kube-system 命名空间、完整列举 Node、读取 kube-node-lease 中对应 Lease。核对精确 ProviderID、CAPI 注解、NodeRef、平台 VM 地址、机器控制器已固定的 Node UID、当前 BootID。Lease 须由该 Node UID 持有，续期年龄小于租期且小于 60 秒。无注册、无心跳或无法取得完整列表时等待。Node 状态和心跳本身不能证明来宾内容。
4. 通过受限站点后端的真实平台连接核实唯一、运行中且受保护的原 VM。Cloud 使用已核验的受限子用户或 Gateway，ZSvirt 要求独立项目 Normal 账号与 Gateway。现有 identity.Pool 会核验完整项目能力，包括创建和回收，纯只读账号无法直接通过该门槛。将后端凭据隔离在独立受信边界，观察者只调用 LookupVM 和 Cleanup.Inspect。除登录、核权、注销外只读原项目网络、VM、归属和标签，不授予观察者删除、隔离、控制台或脚本权限。FullRead 必须有独立的全量可见性证明。

## RegisteredNode 普通观测

普通模式使用工作集群的 Pod 绑定令牌。唯一需要的管理端 TLS 证书属于该集群的观测入口。无需逐机登记密钥、批准 kubelet CSR、安装宿主软件或导出 kubelet 凭据。管理端信任工作集群的既有受限 API 客户端。业务节点首次注册与镜像信任仍须独立验证。一次性引导评估不改变 StopStart。

1. 站点从受保护的工作集群库存选取指定节点的观测 DaemonSet Pod，把 Pod 名称、UID、节点名、DaemonSet UID、专用 ServiceAccount UID 写入本次授权的 ObserverPod。命名空间和账号均固定为 `capz-observer`。授权随 Pod 更换、凭据撤销、启动变化或策略修改失效。只允许受管发布者修改该命名空间、工作负载或其准入策略，禁止租户创建 Pod、访问 exec、调试容器、申请令牌或冒用账号。不得从轮询参数生成授权。
2. 管理端每个工作集群只建立一个 [Channel](../../internal/automation/nodeverify/native.go)，SystemUID 固定为工作集群 kube-system UID。直接提供 TLS 1.3，禁用会话恢复、TLS 卸载和代理，限制请求大小、并发和连接时长。校验两侧平台与节点绑定后，仅在本次 Collect 上下文内发布一次随机挑战。Node InternalIP、Pod HostIP 与平台 VM 地址必须匹配。挑战前后均复核 Pod、账号、节点 UID、BootID 与新鲜 Lease。Pod 必须为 Running、未删除且由原 DaemonSet 控制。
3. 观测 Pod 禁用默认令牌挂载，独立投射 600 秒令牌，唯一 audience 为 `capz.guest/v1/<kube-system UID>`。通过 Downward API 读取自身 UID。只使用受保护的管理端 HTTPS origin 与专用 CA，调用 [relay.Poll](../../internal/automation/nodeverify/relay/poll_linux.go)。每次轮询重新读取投射文件，禁止通过参数、环境变量、UserData 或日志传令牌。进程非 root、禁止提权、移除全部 capabilities，仅挂载观测器规定的只读文件与独占可写水位文件，不挂载 kubelet 密钥或容器套接字。不得向租户开放观测 Pod 或挂载路径。
4. Pod 在同一 TLS 连接用 GET 领取、POST 提交 `/capz.guest/v1/<Pod UID>`，消息体沿用下文协议。路径只用于查找进行中的挑战。两次请求都要经过工作集群 TokenReview，逐项检查唯一 audience、令牌有效期、账号 UID、Pod 名称及 UID、节点名及 UID、凭据 JTI。响应还须匹配签发时的 JTI、TLS 连接、nonce、BootID 与时序。换连接、轮换凭据或超时后重新发起 Collect。不能从不完整响应推断清除。
5. 工作集群客户端在基础权限之外只需针对原 Pod 与 ServiceAccount 的 get，以及 authentication.k8s.io/tokenreviews 的 create。禁止访问 Secret、nodes/proxy、pods/exec、任意调度和令牌签发。观测 Pod 不需要 Kubernetes 资源读写权限。管理端关闭请求头与正文调试、代理记录和令牌回显，仅持久化审计关联与标准化结果。不持久化挑战、令牌或 TokenReview 原件。控制器按核实的原账户、VM、网络、镜像以及 VM 与 tag UUID 两种索引复查原投递通道。

此路径依赖工作集群签发与调度边界。短期 bearer 凭据在被盗后、被撤销或过期前仍存在被冒用风险。TLS 绑定阻止跨连接复用已领取的挑战，不能证明恶意来宾内部事实。不得转换成宿主见证或替代维护批准，凭据疑似泄露即撤销授权、隔离并重新核对。

## PinnedNode 可选独立证书路径

站点签发方必须事先有独立可信的逐机公钥登记渠道。根据已核实的操作、原 VM、工作集群与 Node UID 授予唯一密钥及当前证书，禁止自动批准任意 CSR、按自报名签发、复制 kubelet 私钥或把可复制的 UserData 当作首次身份。没有这种渠道时阻塞。见[首次身份评估](single-use-bootstrap.md)。每台 VM 独立生成密钥，不在母盘上预置私钥。重签或撤销须替换授权版本、证书摘要与监听器并关闭旧会话。

管理端直连已批准且同时出现在 VM 与 Node InternalIP 中的 IP 和端口，无代理、重定向或会话复用。每次协商 TLS 1.3 双向认证，用独立 CA 验证服务端，校验 SPKI 和完整叶证书 SHA-256、单一 ServerAuth 用途、唯一 DNS SAN `node-<VMUUID>` 及 URI SAN `urn:capz:node:<NodeUID>`。客户端使用独立、短时、限本机观测的 ClientAuth 证书，双方锁定同一叶证书摘要。管理端与来宾须校时。

Linux 镜像以非 root、无 capabilities、NoNewPrivileges 的专用账号启动 [relay.New](../../internal/automation/nodeverify/relay/server_linux.go) 返回的服务器，使用 ServeTLS 和预先绑定的授权监听器。仅接收固定路径 POST `/capz.guest/v1`，强制认证独立管理 CA 与客户端证书，调用本地 guestobserver.Run。须保留其单调时间水位及文件权限，不接受命令或目标参数。监听、首次签发、激活、轮换和停机集成由镜像与站点负责，计算宿主无需变动。

独立证书模式同样复读原账户、VM、网络、镜像及按 VM 和 tag UUID 两种索引的原通道。节点认证约束响应的来源、启动身份与新鲜度，无法证明恶意来宾没有保存副本。输出保留 PinnedNode，禁止转换为普通模式或宿主 Witness、宣称硬件证明或据此省略维护停启。

## HostWitness 可选增强观测

缺少受信服务时仅此模式阻塞。[宿主适配器](../../internal/automation/hostverify/client.go) 以独立服务身份和原创建回执调用 [Verifier.Collect](../../internal/automation/attestation/verify.go)。不得新增宿主 Agent、通过 SSH 建立见证或从普通观测构造证明。

| 来源 | 必须独立取得的输入 |
|---|---|
| 管理端原始绑定 | 从受保护创建认领读取 vm.Delivery，含平台、命名空间、稳定 connectionID、项目、Cluster UID、Machine UID、VM UUID、创建操作 ID、镜像和网络、原始引导 Secret UID 与 resourceVersion、UserData 通道。另锁定基础设施机器 UID、账户与原投递 tag UUID。不得从当前标签反推归属。 |
| 授权端 Authorize | 从独立认证的平台会话取得 Scope，从持久化受保护记录同时读取原 Operation 与对应的 Completed 回执，按现行策略核对全量 Subject。仅有创建意图、已受理或结果未知时先对账，绑定授权主体、版本、宿主附着会话代次和到期时间。通过管理绑定与实际工作集群 Node、认证宿主记录独立核实 Node UID 与 BootID。底层协议兼容空 Node UID 的注册前非消费消息，本站点入口仍要求完成注册。缺独立启动身份时停止。 |
| 宿主端 Observe | 从受信站点接口验证服务身份、证书、实际 VM 与会话代次。Witness 的 Subject、Principal、SessionID 和会话截止时间由宿主侧独立核验。只有 Response 来自来宾。不得复制请求中的 Subject 冒充核验，禁止使用 SSH、来宾自报或普通网络访问替代宿主证明。 |
| 平台端 Inspect | 复核独立会话 Scope，要求 LookupVM 恰有一个受保护、归属一致且运行中的实例。以独立受限身份核实原 VM、投递及完整可见的原通道。只能在权属已证实、完整读成功时判定 CopyReadable 或 CopyUnreadable。权限不足、VM 消失、过滤结果或超时均返回错误或 CopyUnknown。 |

Cloud 使用经核验的受限子用户或 Gateway，ZSvirt 使用独立项目 Normal 账号与 Gateway。授权主体和宿主主体必须来自不同的站点信任源，固定为 Verifier 的 Authorizer 与 Observer。适配器从已认证会话提取主体，不接受租户提供的主体名或验证通过标记。未接入认证宿主通道的平台不能使用增强模式。此协议及合成向量不证明现场接口可用。

## 来宾消息

[wire](../../internal/automation/attestation/wire/protocol.go) 定义严格区分大小写的单一 JSON 对象。传输层限读 1025 字节，超过 1024 字节、未知字段、重名字段、缺失字段、类型和版本错误均拒绝。只允许下表字段。时间为 RFC 3339，建议 UTC。

| 方向 | 字段与取值 |
|---|---|
| 管理端至来宾 | version 固定 capz.guest/v1，nonce 为每次随机生成的 32 字节小写十六进制，issuedAt 与 validUntil 界定半开区间，最长两分钟，且不超过授权期。 |
| 来宾至管理端 | 同一 version 与 nonce，本次 Linux bootID（非零小写连字符 UUID），observedAt，outcome 取 Pending、Consumed、Failed、Expired，originalChannel 取 Present、Absent、Unknown。 |

来宾用 ParseChallenge 检查请求和时钟，在同一次启动内读取本机消费结果与原 UserData 通道。不可确定来源或读取失败返回 Unknown。禁止传输、记录或散列引导正文、令牌或认证材料，禁止转发原始错误。验证器不接收外部提交的最终证明。

1. 一个站点共用一个 Client，按 VM UUID 串行采集。先检查独立授权及所选模式的会话，每次生成新挑战。响应必须匹配挑战、当前启动和会话。挑战只存在于本次同步调用，失败、重启或切换主实例后重新采集。
2. 时序要求 issuedAt ≤ 来宾观测 ≤ 管理端收到响应 ≤ 平台完整复读 ≤ 管理端复核完成。拒绝时钟偏差导致的逆序或提前到期，先校时再发新挑战。最终截止时间取挑战、授权与认证会话的最早截止值。
3. 再读授权，要求原主体、原绑定、版本、会话与截止时间均未变。授权端轮换、节点替换、迁移或重附着必须改变相应绑定或代次。发布者仍须在写入点复核版本和截止时间，以资源版本防止旧写入覆盖新证据。
4. 仅在增强模式通过独立宿主证明后，发布者才可按现有约定将已核验的 Outcome、NodeUID、ObservedAt、ValidUntil 与来宾通道状态映射到 v2 guest。CopyReadable 对应 Present，CopyUnreadable 对应 Absent。两侧均不可读仍须单独验证维护批准、停启记录、同一 Node UID 和新 BootID。隔离、撤权、停止投递及控制器最终确认继续依赖独立证据。

## 回收与发布

Collect 的正常预算为 20 秒，关闭专用平台池、调用 Open 返回的 Close 及失败审计各有独立的 3 秒预算。部分打开失败也须返回回收函数。任一失败只返回空观测和固定错误，记录 Started、Observed 或 Unknown 及随机关联 ID、原操作 ID，不记录材料、原始响应或传输错误。审计失败时以在途记录对账。

19.4 读取 Observation 的 Mode、Subject、Revision、AuditID、Outcome、Platform、Guest、ObservedAt、ValidUntil。写入前须重新验证当前授权、版本和截止时间。不得提升保证级别、复制旧证据或把未知当作不可读。两侧均不可读仍需单独验证维护批准、停启记录、同一 Node UID 和新 BootID。详见[验收范围](../../test/bootstrap/nodeverify/README.md)。

## 错误与恢复

| 分类 | 措施 |
|---|---|
| GuestBindingMismatch、ObservationGrantUnavailable | 重查原创建回执、Node 绑定和现行授权。不得借用其他机器的回执。 |
| TrustedHostUnavailable | 补齐经认证的宿主接口、独立主体及当前会话，迁移后重新建立通道。 |
| GuestMessageInvalid、GuestChallengeMismatch、GuestClockOrExpiry | 丢弃当前消息，核对版本、启动身份和时钟，发起全新挑战。 |
| PlatformReadbackUnknown、GuestReadbackUnknown | 恢复原通道完整读取能力，再独立复读两侧。 |
| ObservationInProgress | 等待同一 VM 的在途观测结束。 |

[两端合成向量](../../test/fixtures/attestation/v1.json) 固定请求和响应样例，包含平台标签已撤除而来宾仍可读的情形。测试在运行时换用新 nonce。执行 `go test -count=1 ./internal/automation/attestation/...` 核对字段、两侧状态、跨租户和跨机替换、旧启动、过期、乱序、重放及撤权。现场身份与停启需另行实测。
