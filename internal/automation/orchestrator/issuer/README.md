# 站点许可签发与回查

在管理集群为每个独立站点运行一个 `site-gateway` 签发进程，设置 `CAPZ_GATEWAY_ISSUER_ONLY=1`。默认从 stdin 读 [Config](issuer.go) JSON，设置 `CAPZ_MOUNTED_CONFIG=1` 时从 `/config/config.json` 读取。不能同时启用 CatalogOnly。签发进程使用独立的集群内服务账号，无需平台凭据、Gateway 私钥或监听器管理密钥。该进程不在计算节点运行。

## 预置和权限

1. 在受保护的 SystemNamespace 预置下表对象，每个站点独占输出。固定真实 UID，重建后先重新核验再更新站点配置。RegistrationFile 采用绝对路径，将登记文档以只读卷挂载，确保原子更新能生效。
2. 从站点审批原件填入 Site、Binding、Owner、IdentityName、ResourcePolicy、NetworkID、ImageID、LogDigest 和 ValidUntil。截止时间须在资源策略有效期内。ListenerSHA256 是管理器访问监听器的客户端叶证书 DER 的 SHA-256 小写十六进制。AllowRetire 默认关闭，允许自动退役还须预先确认 Delay、独占根盘、保留策略和无受管外部后端。
3. 使用独立服务账号运行实际 Gateway 并配置相同的 EvidenceUID、Site 和许可源。Gateway 只读许可，独占写入创建、引导标签摘要与标识、停启、网卡和根盘证据。管理器只读许可和证据。将 listener.json 独立投递给[站点监听器](../../../../cmd/site-listener/README.md)。平台管理 API 的显式 HTTP 设置不改变 Gateway 和监听器的双向 TLS。

| 对象 | 固定项 | 签发进程访问 |
|---|---|---|
| ConfigMap capz-site-enrollment | EnrollmentUID | get，读取 enrollment.json 中的站点、申请人和预授权 |
| Secret capz-registration | RegistrationUID | get，核对原申请、受保护对象 UID、修订与挂载文档 |
| ConfigMap capz-guest-evidence | GuestUID | get，核对每个申请的独立维护窗口 |
| ConfigMap capz-member-evidence | EvidenceUID | get，初始空表，按原创建操作 ID 读取 |
| ConfigMap capz-gateway-permits | PolicyName、PolicyUID | get、patch，乐观锁更新 permits.json 和 listener.json |

签发进程还需读取固定租户 Namespace、身份和资源策略。在该租户命名空间内允许 get、list 申请与 ZStackMachine，允许 get Cluster、ZStackCluster、Machine、MachineSet、KubeadmConfig、引导 Secret。引导原文仅在校验完整属主链后在内存中构造摘要，不得将其写入许可、日志或审计正文。平台凭据位于独立管理域，签发账号不得读取。保护这些权限和站点配置，尤其禁止租户和管理器写入站点授权、证据及登记挂载目录。

## 验收与失败处理

- 首先核对目录读取许可。客户端按完整 CatalogQuery 校验 Gateway 返回的摘要，包含版本和全部规格。原机进入 Prepared 后应同时出现只读和创建许可，只有 Claimed 原件可提交。检查 Gateway 的原始任务和独立读回，禁止凭空补录未知任务。
- 签发器每五秒尝试刷新，自动许可滚动更新，通常剩余 30 到 90 秒，受更早的审批、日志和维护窗口期限约束。删除、重建或不可读时停止放行，已发出的许可最迟在截止时间失效。外部独立批准的恢复许可可写入同一受保护对象的 delegated.json 数组，禁用创建和目录访问。它们有独立期限，撤销时须同步移除。
- 取消后不再签发创建。原对象消失后，只有未过期且仍挂载的原登记可自动签发独立根盘回查，不能重新发出删除。遇到同名换 UID、回执缺失、注销未确认或未知会话时先隔离并核对原件。恢复原任务或等待独立授权，禁止重放写入。确认原件和回收结果后再撤销登记并回收该站点专属证据。
