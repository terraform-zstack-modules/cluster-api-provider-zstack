# 受托 TCP 成员与原客户端切换验证

在两端专用入口 VM 上部署[独立服务](../../../cmd/site-listener/README.md)。现有共享监听器未获得委托，不对其写入。入口成员切换的专项验证见下文，完整 Kubernetes 交付另验。支持矩阵仍以[入口约束](../../../docs/design/endpoint-matrix.md)为准。

## 站点适配器

站点受保护的登记提供独立 HTTPS 源地址（仅 scheme 和 authority）、专用 CA 与客户端证书、不可变的 `frontend.Delegation`。控制面证书与集群 API 证书分别管理。不得从申请参数读取源地址、委托或密钥。控制器在已认证的 Compute 会话内调用 `frontend.Controller.Reconcile`。接线由交付协调器负责。

- 使用 TLS 1.3，向 `/capz/v1/members` 发送 JSON POST。字段定义见 [Request 和 Reply](../../../internal/automation/frontend/client.go)。每次请求生成新 Nonce，Change 为 null 时执行权威读。禁止代理、重定向、自动写重试。单次通信上限 5 秒，每轮协调上限 30 秒。握手中必须请求并发送客户端证书。站点须独立证明服务端校验客户端身份、权限、过期与撤销，客户端无法仅凭握手证明这些行为。
- 服务端从自身登记和认证身份解析 Current，核实申请、Cluster、基础设施三个 UID、平台账号、完整 Target、预留版本、授权、计划、有效期和清退状态。禁止直接采信 Expected。授权、凭据、计划或归属变化须隔离旧写入者。退役时只允许原申请的明确旧成员。单独拒绝未授权的读、增、删和整表覆盖。
- Change 仅允许一个成员的加或减。站点须在同一事务中复核授权和共享版本，按授权、计划和方向去重，持久化成员、回执和不可复用的新版本，隔离尚未完成的替换。所有写入者共用一张真实转发表。参见 [Store 语义](../../../internal/services/loadbalancer/member.go)。内存 Listener 只用于测试。
- 成功返回 200、原 Nonce、Current、权威 Snapshot 和本计划的 Added、Removed 布尔回执。拒绝空成员集的 null 表示，使用空数组。版本冲突返回 409，权限不足返回 401 或 403。不可确认时保留原计划，下一轮先读回。成功写入后仍需再协调到 done。已存在的同名成员、相同地址或无回执的缺席不能证明本次操作成功。
- 活动申请须经 `lease.Manager.Current` 读回，删除时 `Controller.Retire` 只经 `Retiring` 获取原绑定并受独立的删除委托约束。先摘成员再回收相应 VM。只有另行完成发布者隔离及独立回查后才能释放租约。禁止删除前端。

## 在受限平台会话中调用

管理侧在每轮协调时重新读取批准计划、站点委托与租约。以受保护的原连接、项目与网络构造 `identity.Request`，将 `Bound` 固定为创建时的 Scope。使用该平台已登记的 `identity.Pool` 和现行权限预检。以下为共享协调器调用示例，未接线到 20.4。

```go
ctl := frontend.Controller{
    Authority: leases, Origin: siteOrigin, Listener: listenerIdentity,
    Original: originalClient, Created: readProtectedCreate,
}
var done bool
reason := contracts.PermissionDenied
err := pool.WithSession(ctx, request, func(loan context.Context, api contracts.Compute) {
    done, reason = ctl.Reconcile(loan, api, approvedPlan, delegation)
})
// 只有 err == nil && reason == contracts.NoFailure && done 才能放行。
// 写后或回执不明均按原授权和计划重新进入本轮，先读回。
```

- `readProtectedCreate(ctx, binding) (frontend.Creation, error)` 须按原申请锁定 Machine 与基础设施 UID，通过 [BindingStore](../../../internal/services/identity/binding.go) 复核当前创建操作和删除栅栏。核对同一操作的 [CreateJournal](../../../internal/services/vm/provision.go) 和原 NetworkID，返回原 Operation、其受保护的 Completed 回执、NetworkID 以及从同一操作原始提交记录独立取得的 OriginalTaskID。两端同步成功时任务号为空。Cloud 异步任务号由平台分配，须为 32 位小写十六进制并与原任务号相同。ZSvirt 异步任务号还须等于创建操作 ID。不得从当前回执反填原任务号。缺失或不一致返回错误。Claimed、任务 ID、状态字段或 VM 存在均不能替代回执。回调只读管理侧记录，禁止嵌套借用同一会话。
- Cloud 和 ZSvirt 受限会话均以绑定中的 VM UUID 读取运行中实例。在目标 L3 上仅接受唯一启用、归属该 VM 的网卡。读取网络、地址池、账号引用及受保护归属标签，并再次读取网卡核对。发现结果须与站点独立签发的完整新成员一致，不能据此自行扩充委托。监听器每次读写前都复核原操作及回执。无创建证据、角色权限不足或网卡漂移均停止挂载，禁止切换到管理员账号。
- 清退在相同的受限会话中调用 `ctl.Retire(loan, api, approvedPlan.Target, retiringDelegation)`，独立删除委托仅允许摘旧。删除不依赖重新取得创建许可。

## 可重复验证

1. 在获准的 Cloud Linux 构建机执行 `go test ./internal/cloud/zstack ./internal/cloud/zsvirt ./cmd/site-listener ./internal/automation/frontend ./internal/cloud/internal/frontend ./test/network/tcp-managed`。两端使用合成 HTTP 平台回包验证唯一网卡发现、重复网卡、回读漂移、已撤权、错误归属、停机及网关地址拒绝。普通单测覆盖授权范围、凭据脱敏、单向 TLS 拒绝、SAN、握手超时、响应长度与恢复采样。默认跳过隔离网络测试。
2. 在仓库根目录以非特权用户执行 `test/network/tcp-managed/isolated.sh`。需要非交互 sudo、unshare、ip 和 setpriv。脚本仅在新网络命名空间内配置 lo 地址，降权运行测试，退出时销毁网络和临时程序。内存适配器只在内存中使用证书，独立服务在专用临时目录读取本次生成的合成证书，结束后清退。
3. 获得独立站点委托后，分别按下节进行两平台现场验收。隔离测试的两条路径仅改变平台分支，平台会话、NIC、租约、授权和 API 后端为合成输入。监听、透传、证书握手、冲突、断连和客户端重连使用真实套接字与共享成员表。

| 隔离测试输入 | 预期及实测 |
| --- | --- |
| 空表 v0，拒绝 NIC 确权 | 无写入。允许后首挂 v1，原客户端成功，错误 SAN、错误 CA 和无凭据均失败 |
| v1，新后端未就绪 | 拒绝加入。恢复后停旧机模拟服务并确认中断，新成员加入 v2 后丢弃 HTTP 回执 |
| v2，直接探活成功但前端故障 | 保留双成员。恢复后重新探测前端再摘旧，v3 仅新成员，不重复添加 |
| v3，外部成员抢先写 v4 | 旧版本撤回返回冲突。读回 v4 再摘本端，提交 v5 后丢回执，重放两次无新增写入，外部成员仍经原前端提供服务 |

版本号仅表示观察顺序，实际修订值是不透明的。一次隔离运行中，从关闭旧服务到原客户端经同一地址、CA、凭据从三个源地址复验成功，Cloud 分支约 42 ms，ZSvirt 分支约 36 ms。均在同一构建机内，不能推算现场恢复时间。

## 2026-12-29 独立进程回归

在 Cloud Linux 构建机的独立网络命名空间以非特权用户启动实际 [site-listener](../../../cmd/site-listener/README.md)。使用合成的 Basic L3、VM、NIC、委托和 API 后端，分别运行 Cloud 与 ZSvirt 适配分支。每种分支均以两张来自同一受信 CA 的不同客户端证书验证授权隔离。

1. 空表初始化，再初始化被拒绝。首挂后用原客户端验证可用。停止旧后端并确认中断，加入新成员，在重叠期强制杀死进程并重启。读回相同成员版本和 Added 回执。原客户端从三个地址经同一前端和 SAN 复验成功后才摘旧。末次实测从停旧到三源复验约 98.69 ms 和 101.80 ms。
2. 外部持有人使用独立证书新增成员，旧版本摘除收到 409。读回、按新版本仅摘本申请的成员。再次强制重启，原操作重复核对两次均不改表。撤权后管理请求被拒，外部成员仍在提供转发。
3. 外部持有人用独立清退委托撤最后一员，原委托证书无权操作。重启后读回非 null 空数组和 Removed 回执。最终状态为 0 成员、0 启用授权，无待完成替换。空表与撤权均不能单独代替 18.3 的发布者隔离及独立回查。

四个变更包单测、竞态检测、vet 和 lint 通过。进程、临时密钥和命名空间已清退。上述耗时仅描述隔离回归，未测量两个真实站点的切换时间。

## 现场只读探针

1. 分端核实版本、项目、独占预留、Basic L3、双向路径、健康检查、委托与回收范围。在获准的构建机执行 `go build -o tcp-managed ./test/network/tcp-managed`。在管理端与每个实际节点网络启动探针。由受保护的输入管道通过标准输入传入单个 JSON 对象，字段为 `Platform`（cloud 或 zsvirt）、`Address`（原 IPv4）、`CA`、`Cert`、`Key`（原客户端 PEM）和 `Samples`（2 至 600）。勿在命令行、文件或日志中保留凭据。
2. 在首挂成功后启动采样，再通过受托适配器执行替换、冲突、断连与撤回。探针只访问原地址 6443 的 /readyz，要求前端 IP SAN、客户端证书请求、可信 TLS、200 与 ok。每次结束后间隔一秒。首样本失败或结束时仍未恢复，退出非零。恢复区间从首次失败请求开始到下一次成功响应结束，未采到失败不能声称零中断。
3. 在受保护的验收记录中按平台保存脱敏版本、原 UID、操作前后授权和成员版本、各观察点的地址与证书核对结果、采样区间及最终归属。确认原前端和并发成员未被撤回。按原 UID 清退测试资源，禁止 Expunge。

## 2026-12-29 双平台独立入口实测

每端使用一台独立监听器和三台私网 VM。Cloud 5.7.0 使用 EIP 管理入口，ZSvirt API 1.2.0 使用非系统端口组的第二张网卡管理入口。两端业务入口均在有 DHCP 和 UserData 的 Basic L3 上，预留动态池之外的独立 IPv4。验证前按平台读回和地址冲突检测确认可用。测试账户、地址、证书、资源标识和原始输出不入库。

| 站点 | VM 和 NIC 实时复核次数 | 故障恢复单次观测 |
| --- | ---: | ---: |
| Cloud | 23 | 155 ms |
| ZSvirt | 23 | 99 ms |

1. 根据独立的创建结果和平台读回固定 VM、镜像、网卡和三层网络。每台来宾的 instance-id 与原 VM 一致。用两个独立客户端身份和不同授权分别管理本申请与外部成员。使用真实 `site-listener` 进程，按[进程测试](site_test.go)的事务次序，在三台 VM 的独立测试进程上提供需要客户端证书的 HTTPS `/readyz`。原证书验证成功，错误 SAN、不受信 CA 和无客户端证书均失败。
2. 首挂后接入候选，关闭候选的 TCP 监听。旧成员继续服务，修订改变，按旧版本摘除返回 409。随后停旧后端、确认中断、恢复候选、重启入口进程并核对持久化回执，再从入口和三台 VM 复用原客户端访问。表中时间从停止旧服务前计至这四次复验完成。两次均为单轮测试，不代表生产恢复时限。
3. 外部授权加入成员后，旧版本摘除被拒绝。重读后只摘本申请成员，重启、重放和撤权后外部成员仍可服务。最后由外部持有人独立清退，确认空成员表、零有效授权、无未完成替换。

现场临时驱动使用 CLI 按原 UUID 核实实例状态、镜像、网卡、地址及网络。控制器的申请、租约和 CAPI 绑定使用测试值，后端未运行 kube-apiserver。SDK 归属校验由单独的模拟平台测试覆盖。Cloud 演练后增加了同修订并发回退保护，ZSvirt 复测使用该修订；两个平台分支均在隔离进程中回归。应用层返回失败时不重放 TCP 字节，单独的 `/readyz` 成功也不能替代服务端认证审计。
