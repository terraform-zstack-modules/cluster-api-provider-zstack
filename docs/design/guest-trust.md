# 逐机观测协议 capz.guest/v1

管理端只用 [Verifier.Collect](../../internal/automation/attestation/verify.go) 主动采集。正常返回表示获得了本次逐机读数，任一侧仍可读时必须继续阻塞清理。接口不签发停启、隔离或删除权限，保留 [v2 逐机证据](../../internal/registration/README.md) 的授权和观测两路来源。

## 管理端边界

| 来源 | 必须独立取得的输入 |
|---|---|
| 管理端原始绑定 | 从受保护创建认领读取 vm.Delivery，含平台、命名空间、稳定 connectionID、项目、Cluster UID、Machine UID、VM UUID、创建操作 ID、镜像和网络、原始引导 Secret UID 与 resourceVersion、UserData 通道。另锁定基础设施机器 UID、账户与原投递 tag UUID。不得从当前标签反推归属。 |
| 授权端 Authorize | 从独立认证的平台会话取得 Scope，从持久化受保护记录同时读取原 Operation 与对应的 Completed 回执，按现行策略核对全量 Subject。仅有创建意图、已受理或结果未知时先对账，绑定授权主体、版本、宿主附着会话代次和到期时间。通过管理绑定与实际工作集群 Node、认证宿主记录独立核实 Node UID 与 BootID。注册前允许 Node UID 为空，此时禁止 Consumed。缺独立启动身份时停止。 |
| 宿主端 Observe | 从受信站点接口验证服务身份、证书、实际 VM 与会话代次。Witness 的 Subject、Principal、SessionID 和会话截止时间由宿主侧独立核验。只有 Response 来自来宾。不得复制请求中的 Subject 冒充核验，禁止使用 SSH、来宾自报或普通网络访问替代宿主证明。 |
| 平台端 Inspect | 复核独立会话 Scope，要求 LookupVM 恰有一个受保护、归属一致且运行中的实例。以独立受限身份核实原 VM、投递及完整可见的原通道。只能在权属已证实、完整读成功时判定 CopyReadable 或 CopyUnreadable。权限不足、VM 消失、过滤结果或超时均返回错误或 CopyUnknown。 |

Cloud 使用经核验的受限子用户或 Gateway，ZSvirt 使用独立项目 Normal 账号与 Gateway。授权主体和宿主主体必须来自不同的站点信任源，固定为 Verifier 的 Authorizer 与 Observer。适配器从已认证会话提取主体，不接受租户提供的主体名或验证通过标记。未接入认证宿主通道的平台保持阻塞。此协议及合成向量不证明现场接口可用。

## 来宾消息

[wire](../../internal/automation/attestation/wire/protocol.go) 定义严格区分大小写的单一 JSON 对象。传输层限读 1025 字节，超过 1024 字节、未知字段、重名字段、缺失字段、类型和版本错误均拒绝。只允许下表字段。时间为 RFC 3339，建议 UTC。

| 方向 | 字段与取值 |
|---|---|
| 管理端至来宾 | version 固定 capz.guest/v1，nonce 为每次随机生成的 32 字节小写十六进制，issuedAt 与 validUntil 界定半开区间，最长两分钟，且不超过授权期。 |
| 来宾至管理端 | 同一 version 与 nonce，本次 Linux bootID（非零小写连字符 UUID），observedAt，outcome 取 Pending、Consumed、Failed、Expired，originalChannel 取 Present、Absent、Unknown。 |

来宾用 ParseChallenge 检查请求和时钟，在同一次启动内读取本机消费结果与原 UserData 通道。不可确定来源或读取失败返回 Unknown。禁止传输、记录或散列引导正文、令牌或认证材料，禁止转发原始错误。验证器不接收外部提交的最终证明。

1. 一个站点共用一个 Verifier，按 VM UUID 串行采集。先检查独立授权和宿主会话，每次生成新挑战。响应必须匹配挑战、当前启动和会话。挑战只存在于本次同步调用，失败、重启或切换主实例后重新采集。
2. 时序要求 issuedAt ≤ 来宾观测 ≤ 管理端收到响应 ≤ 平台完整复读 ≤ 管理端复核完成。拒绝时钟偏差导致的逆序或提前到期，先校时再发新挑战。最终截止时间取挑战、授权和宿主会话三者最早值。
3. 再读授权，要求原主体、原绑定、版本、会话与截止时间均未变。授权端轮换、节点替换、迁移或重附着必须改变相应绑定或代次。发布者仍须在写入点复核版本和截止时间，以资源版本防止旧写入覆盖新证据。
4. 发布者可将已核验的 Outcome、NodeUID、ObservedAt、ValidUntil 与来宾通道状态映射到 v2 guest。CopyReadable 对应 Present，CopyUnreadable 对应 Absent。两侧均不可读仍须单独验证维护批准、停启记录、同一 Node UID 和新 BootID。隔离、撤权、停止投递及控制器最终确认继续依赖独立证据。

## 错误与恢复

| 分类 | 措施 |
|---|---|
| GuestBindingMismatch、ObservationGrantUnavailable | 重查原创建回执、Node 绑定和现行授权。不得借用其他机器的回执。 |
| TrustedHostUnavailable | 补齐经认证的宿主接口、独立主体及当前会话，迁移后重新建立通道。 |
| GuestMessageInvalid、GuestChallengeMismatch、GuestClockOrExpiry | 丢弃当前消息，核对版本、启动身份和时钟，发起全新挑战。 |
| PlatformReadbackUnknown、GuestReadbackUnknown | 恢复原通道完整读取能力，再独立复读两侧。 |
| ObservationInProgress | 等待同一 VM 的在途观测结束。 |

[两端合成向量](../../test/fixtures/attestation/v1.json) 固定请求和响应样例，包含平台标签已撤除而来宾仍可读的情形。测试在运行时换用新 nonce。执行 `go test -count=1 ./internal/automation/attestation/...` 核对字段、两侧状态、跨租户和跨机替换、旧启动、过期、乱序、重放及撤权。现场身份与停启需另行实测。
