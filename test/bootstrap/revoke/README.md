# 按实例撤除引导副本

每个平台、版本、入口、连接、项目、网络和镜像组合分别验证。仅可用授权的隔离环境。先以无秘密的独立随机标记验证隔离，再使用专用控制面的短时加入材料。验收范围是原平台标签与原来宾元数据通道，不涵盖来宾本地缓存、备份或上游 Secret 的销毁。

## 接入条件

在受保护的管理服务中将 `zstack.NewCleanup` 或 `zsvirt.NewCleanup` 注入 6.5 的 `vm.BootstrapCleanup.Channel`。没有可信外部实现时保持未验证。以下条件缺一不可。

- `CleanupControls.Resolve` 从独立、只读的签发与投递记录取得 `CleanupGrant`，在每次读写时复查当前授权、期限、管理对象、项目账号、连接 Secret 引用、镜像、网络、VM 与唯一受保护的归属标签。创建阶段锁定 Machine、VM、创建操作、Secret UID 和 resourceVersion。平台分配标签后立即绑定该签发的唯一 TagUUID。不得从当前标签或待清理对象反推历史绑定。要求 VM 和标签 UUID 不可重用、标签不可原地换料，归属与授权在提交窗口内受保护。缺少这类保障的部署不支持。
- `Access` 为 Gateway 时，仅网关保管平台凭据并强制租户和对象范围。Cloud 的 Native 还须独立证实原生租户隔离。ZSvirt 1.2.0.62 的 Normal 账号在仅授予系统标签查询权限时仍能读取跨账号测试标记，不支持该原生路径。不得向租户开放可绕过网关的凭据或转发任意查询。网关也须通过第二租户实测。
- `FullRead` 要求当前受信服务账号可完整查询目标 VM、账号映射、归属及系统标签。按实际发行版检查 APIQuerySystemTagMsg、APIDeleteTagMsg 等权限及审计。单独授权 AllowRemove 和 AllowIsolate。取消由可信管理记录设置 Cancel。只允许清除所绑定的引导副本。
- `CleanupControls.Guest` 通过独立认证且防重放的受保护通道，在每次 Read 中按本次签发和实例身份核实消费状态和原元数据读取结果。核实原集群实际 Node UID 和实例关联后才可报告 Consumed。不得信任租户提交的成功标志。失败、过期或取消时，Isolate 应停止投递、隔离实例并通知签发方作废凭据。复读时分别核实隔离、停止投递和签发方失效记录。无法认证或失去通信时保持未知。回调不得递归借用同一会话。
- 在每次写入前，适配器以当前项目会话复查实例及归属，分别按 resourceUuid 和 uuid 查询完整的 `GET /zstack/v1/system-tags`。仅对唯一匹配的非固有 userdata 标签发送 `DELETE /zstack/v1/tags/{tagUUID}?deleteMode=Permissive`。同一创建操作和标签固定使用同一撤除任务号。异步受理只核对任务号，不访问返回地址。响应丢失也要先复读。平台已无标签但来宾仍可读须保持失败，不得重发引导或扩大全局清理范围。

## 热撤除与受控维护

- Hot 仅适用于在线删除后原来宾立即或经等待复读确认不可再取回标记的组合。核对消费前后仍为同一启动周期，再单独重启并复读。
- ZSvirt 1.2.0.62 的已测 Flat 组合在删除标签 75 秒后仍可通过原来宾通道读取标记。该组合热撤除失败。不得将后续停启的结果记作在线成功。
- StopStart 只适用于独立批准的维护窗口。平台已删除且来宾仍可读时先保存失败快照，保持清理失败并报告残留风险。另行核实目标归属、节点健康、排空和可用性预算，获批后由维护人员停机再启动原 VM。核对停启操作审计和双通道复读，再执行一次独立重启并复读。适配器不会自动停机。若原计划只验证 Hot，保留原只读目标和失败证据，另在停机前根据独立维护批准书锁定仅 Method 变化的 StopStart 目标。禁止按结果反推授权。

## 现场验收

1. 在受保护目录预登记目标与邻机。用不同标记，分别确认来宾只能读取自身标记。核对账号、归属和签发后从平台创建回执补齐标签 UUID，在撤除前锁定独立目标文件。延缓消费并确认未提前执行删除。对第二租户以其自身资源作可读对照，在原标记仍存在时确认无权读取、修改或下载目标。仅在独立确认访问隔离时接受范围过滤后的空结果。不得尝试对真实他人资源执行写入。
2. 从原控制面和受信通道核实加入和消费，记录实际撤除时刻。分别在撤除前、撤除后和目标重启后以原权限复读两台实例的平台和来宾通道。来宾从原元数据服务实时读取，先验证实例身份、服务健康和访问权限。只有确认原内容不可取得才记 Absent。超时、权限拒绝、服务断开、错误页面、仅标签消失均不能证明来宾不可读。复核邻机原标记仍在，原节点 UID 保持，核对首次引导执行记录确保加入仅执行一次。
3. 扫描日志、状态、事件和审计，确认未暴露标记、材料或凭据。撤销临时授权和令牌，核实专属 VM、根盘等测试资源回收及延迟删除状态。独立审计方保管原始记录，仅输出下列脱敏摘要。命令须对每个组合分别运行，并确认无跳过。

```sh
CAPZ_REVOKE_TARGET=/secure/target.json CAPZ_REVOKE_EVIDENCE=/secure/evidence.json \
  go test -count=1 -run '^TestRevokeEvidence$' -v ./test/bootstrap/revoke
```

### 文件约定

使用 [严格 JSON 结构](evidence_test.go)，时间为 RFC 3339。两文件都包含以下顶层字段，不嵌套整份目标。

| 字段 | 要求 |
| --- | --- |
| Version、Access | 数字发行版本和已验证的 Gateway 或 Native |
| Method | Hot 或 StopStart，分别验收和记录支持范围 |
| Scope | Platform 为 cloud 或 zsvirt，另含 Namespace、ConnectionID、Project |
| Account、Network、Image | 项目账号、网络、镜像 UUID |
| Target、Neighbor | 各含 Machine、VM、Job、TagUUID，Job 为创建任务。上述资源标识均为不重复的非零 32 位小写十六进制值 |

证据文件另含以下字段。

- Before、After、Reboot 各含 At、VM、NeighborVM、NodeUID、BootID、JoinCount，以及 Platform、Guest、NeighborPlatform、NeighborGuest。两侧目标均须从 Present 变为 Absent 并在重启后保持，邻机始终为 Present。
- BootID 和 NodeUID 为小写带连字符 UUID。Reboot 的 BootID 必须与所有先前启动周期不同。JoinCount 为 1 且 NodeUID 稳定。尚未加入时仅 Before 可用 JoinCount 为 0 和空 NodeUID。
- Hot 模式要求 Before 与 After 的 BootID 相同，省略 Hot 和 MaintenanceApproved 字段。
- StopStart 模式另要求 MaintenanceApproved 为 true，Hot 为停机前复读失败的完整快照，字段与 After 相同。Hot.At 严格在 RemovedAt 与 After.At 之间，目标 Platform 为 Absent、Guest 为 Present，邻机仍双侧 Present。Hot 与 Before 的 BootID 相同，Hot、After、Reboot 三个启动周期各异且同一 NodeUID、JoinCount 均为 1。After 在受控停启后采集，Reboot 在随后独立重启后采集，均须双侧不可读。
- 严格时间顺序为 Before.At、ConsumedAt、RemovedAt、After.At、Reboot.At。CrossTenantDenied、DelayedUntilConsumed、NoSensitiveOutput 和 Cleaned 均须有独立记录支持且为 true。

默认测试只演练合成证据和 HTTPS 夹具。摘要检查无法证明来源真实性，必须独立审核预登记、双通道取证和回收记录。未实测、仅模拟、最终来宾仍可读或授权隔离失败的组合均不得列入支持矩阵。

### 原生日志复查

Cloud 5.5.22.430 和 ZSvirt 1.2.0.62 的隔离试验中，默认平台日志会记录合成引导标记或其可还原的 Base64。仅检查 Provider 输出会漏检。默认配置不得签署 NoSensitiveOutput。先在专用环境核对管理服务、API 审计和 KVM 代理的写入前字段脱敏，保留审计主体、动作、对象、结果与事件数。检查代理自动更新和重连后的配置，任何漂移都要重新验证。原失败证据按受限审计要求保存。

用独立受保护的 JSON 对象将目标和邻机的 32 位小写 VM UUID 各映射到专属随机 ASCII 标记，长度 24 至 128，仅用字母、数字、下划线和连字符。仅用无权能标记。通过标准输入传递。在私有目录按本轮起止时间保存三份不再追加的完整原生日志，包含轮转片段。

```sh
python3 -B native_logs.py management-server.log zstack-api.log zstack-kvmagent.log < markers.json
```

退出码 0 要求三份日志分别含全部受测 VM 的标识，且标记原文与连续 Base64 三种偏移均未命中。1 表示命中或覆盖不全，2 表示输入错误。只输出行数、命中行数和覆盖对象数。此检查不能证明片段完整性，也不能排除分行编码、其他变换及其他通道的泄漏。还需核对脱敏事件与原始任务回执，独立检查状态、事件、其他日志与审计记录，再决定 NoSensitiveOutput。
