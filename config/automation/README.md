# 启用单站点自动交付

默认保留 v2 登记和原管理器参数。未配置 CAPZ_AUTOMATION_DIR 时不启动申请协调器。启用后仅接管指定租户、原申请人 UID 与名称、连接及策略 UID 均匹配的申请。外部管理标记和其他终结器会阻止接管。旧登记仍使用原会话池。站点配置无效时管理器拒绝启动，Gateway 授权失败时禁止切换到直连。

## 站点准备

1. 确认管理集群、租户和独立的网关、探针日志命名空间。按源码中的 `internal/automation/orchestrator/issuer/README.md`建立独立签发器、Gateway 与监听器，预置登记、证据和维护对象。管理器不能修改许可证或自行签发授权。业务 API 必须允许从管理集群访问。平台 HTTP 的显式授权不改变业务 API 和站点双向 TLS 的要求。
2. 按下表将角色分别授予实际主体。每个命名空间只部署对应文件。issuer-cluster.yaml 的三个名称必须替换为核准对象。不要递归 apply 本目录，文件中没有默认绑定。
3. 按下文创建站点卷，先用服务端 dry-run 核对补丁、镜像摘要及权限，再将 enable.patch.yaml 作为 JSON Patch 应用于本版 Provider Deployment 一次。保持 leader election 开启。两个副本必须使用同一配置。更新静态站点参数或证书后完成滚动重启。

| 范围 | 文件 | 角色与主体 |
| --- | --- | --- |
| 受保护管理命名空间 | manager.yaml | request-ledgers 给管理器，issuer-policy 给签发器，gateway-member-observer 给站点证据写入者 |
| 单个租户 | tenant.yaml | 另将 [zstack-request-submitter](../rbac/request_submitter_role.yaml) 给原申请人，request-retirement 给管理器，issuer-reader 给签发器，worker-scaler 给专用扩缩账号，registered-submitter 给专用提交账号 |
| 独立日志空间 | journal.yaml、probe.yaml | 管理器分别使用网关和探针日志，禁止绑定到租户空间 |
| 集群 | actors.yaml、issuer-cluster.yaml | management-identity 给提交与扩缩主体，submission-review 给提交主体，issuer-site-reader 给签发器 |

监听器账号仅在受保护命名空间绑定 address.yaml，在对应租户空间绑定 address-tenant.yaml。监听器应独立核实地址独占证明、连接和发布状态，再更新地址库存。

申请人须由管理 API 认证为具备非空稳定 UID 的普通用户。仅有 CN 且未返回 UID 的证书不能满足该条件。v2 管理器的基础 ClusterRole 已有跨命名空间读取单个 Secret 的权限。新增 Role 只限制增加的权限，不能抵消原有授权。平台长期凭据保留在独立网关管理域。申请人和提交服务账号均不得读取这些凭据。

租户的 Machine patch 用于缩容终止钩子。Kubernetes RBAC 无法把 patch 限定到单个注解，必须隔离租户并保护管理器身份。扩缩账号只能调整原 MachineDeployment 的 scale 子资源。不要向申请人提供管理器、签发器或网关凭据。

## 只读挂载

- Secret capz-automation-site 包含按 源码中的 `internal/automation/orchestrator.Config` 严格编码的 site.json、management.ca 及 listener 和 gateway 各自的 .ca、.crt、.key。使用不同客户端证书，固定网关服务端 SPKI 的 SHA256 十六进制值。UID 字段取自对象创建后的元数据。重建对象需要重新审批。
- Secret capz-automation-actors 中的 submit.token 与 scale.token 分属租户命名空间下的专用提交与扩缩 ServiceAccount，名称和 UID 分别固定在 SubmitName、SubmitUID 和 ScaleName、ScaleUID。原申请人只具有申请权限，禁止将七对象写权限授予租户用户。由授权方在过期前轮换短期令牌，使用整个投影卷，每轮重新读取。禁止 subPath 和长期管理员令牌。
- ConfigMap capz-automation-materials 中 template.yaml 对应发行包 templates/cluster-template.yaml，runtime.json 对应 templates/addons/cni/runtime-lock.json。限制所有挂载源的写权限。
- 无人值守删除需要单独核准 AllowCancellationRoute。先确认管理器可达原私网控制面地址，API 证书 SAN 覆盖该 IP，并已成功固定原 KCP、Secret、CA 和 kube-system UID。撤销入口后仅使用受核验的原成员。未授权、无原绑定或身份变化时，依赖业务 API 的回收会保留终结器。排障时不得移除终结器或跳过证书验证。

管理器与签发器仅读取 capz-guest-evidence。独立审批方按 guest/policy.SiteApproval 将 site.json 写入该 ConfigMap 的 data。Subject 包含精确 Owner 和 Binding，Window 使用空的三 UID Binding、明确 Scope、独立审批号、有效时间及逐项许可。受保护登记匹配后按实际申请、集群、基础设施 UID 派生本次许可。既有 approval.<申请 UID> 条目优先，条目损坏时拒绝。维护操作 ID 再按原机创建操作派生。

## 受控访问

由可信服务调用源码中的 `orchestrator.Reader.Download`，将结果直接写入已认证调用者的受保护输出流。该接口不提供公共下载地址。为同一个管理集群分别配置原申请人、站点只读客户端与专用代理。原申请人必须有可验证的名称及 UID，租户与命名空间一致。代理固定完整 ServiceAccount 用户名和 UID，按源码 `test/delivery/access/rbac.yaml` 限定可读的具体资源名。不得将代理令牌交给申请人。

固定登记对象 UID、管理集群身份和探针命名空间。Current 必须使用在线登记存储的 CurrentPublication 复核当前发布，Audit 接入受保护的访问审计。登记失效、权限撤销或身份不符时拒绝发放。禁止将输出流写入日志、状态或事件。

## 验收与回退

观察申请先获得保护，再登记和安装网络。核对维护签收、探针清退和最终阶段，单工作节点应显示 Degraded。验证管理器换主后继续处理原 UID。回退前先完成在途维护、缩容和删除，逐一核对平台回收、入口撤销及权限注销。旧管理器不能接管未完成的自动申请。保留登记、审批和审计记录。

若探针轮次在写入中断后仍未确认清理，原申请保持 CleanupPending。换主或等待超时不能证明旧写者已隔离。恢复服务必须先独立确认旧写者失去写权限，再以受保护的原轮次 ID 和创建回执调用 `readiness.Monitor.Recover`。缺少 UID 回执、同名替换或不能确认隔离时保留现场。禁止手工清空探针账本。
