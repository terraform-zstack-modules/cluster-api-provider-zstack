# 自动交付的来宾观测与维护

站点在管理侧预置受保护的 `capz-guest-evidence` ConfigMap。发行器与控制器只能按原 UID 读取。独立授权方在 `approval.<requestUID>` 写入 [policy.Approval](policy/window.go) 的严格 JSON。绑定包含请求、Cluster、基础设施对象三项 UID 及完整平台作用域。ApprovalID 使用与原登记、创建和 VM 不同的 32 位小写十六进制标识。Opens、Closes、ValidUntil 使用带时区的 RFC 3339 时间。只读授权到 ValidUntil 为止。写操作另受 Opens 和 Closes 约束。授权变更须保留原任务可核对的窗口及标识。

- AllowRead 允许核对受保护的创建记录和原通道。AllowRemove、AllowStopStart、AllowCancel 分别限定原副本清除、停启和取消。维护还须由站点确认 LoadProtected，并通过资源策略和 Gateway 的相应授权。控制器不能为自己审批。
- `capz-member-evidence` 由 Gateway 在受限平台会话注销后记录任务、目标与电源回读。`capz-maintenance` 保存原 BootID、停启意图、回执和签收。控制器重启先恢复已登记的动作，在单控制面停机期间通过管理面和 Gateway 工作。未知响应只回读，禁止重发。
- 工作负载访问使用原 KCP 凭据、固定 CA、API 地址和 kube-system UID。网络就绪且工作节点池尚未收敛时，先核验控制平面机器的原始绑定、节点身份和当前授权，在业务集群预装观测组件，供中途取消时核验清理结果。取消流程不能借退出凭据安装组件。正常维护仍会复核或按需创建专用命名空间、无自动令牌挂载的服务账号和 DaemonSet。仅使用已封装的本地镜像、非特权身份和受限路径。镜像须与 [observer.go](observer.go) 的平台架构、镜像摘要、UID、GID 及文件布局一致。禁止其他主体修改或进入这些 Pod。管理器仅通过原 API 的 WebSocket v5 对指定 Pod 执行固定命令。投射令牌和来宾程序分别属于不同容器。两次 TokenReview 和挑战均须在原有效期内成功，时钟偏差只能由等待吸收。
- 引导令牌撤销由受信工作负载 API 只读确认。Provider 不解析引导令牌。只查询 Secret 元数据，必须确认 kube-system 中没有剩余 bootstrap token Secret。不会删除其他节点的令牌或根据超时推断撤销。未撤销可能延后签收。来宾原副本和平台原副本另行验证。
- 缩容仅对 CAPI 已实际选中并完成排空的原 Worker 发放取消证据。先核对原工作池、已批准的缩容意图、专属 pre-terminate hook、CAPI finalizer、隔离与撤销记录。基础设施对象进入删除后，只检查现有证据。未完成或失效时停止放行，不能扩大到整个工作池。

## 验证

在项目配置的 Linux 构建环境提供匹配的 envtest 工具，执行以下命令。

```sh
go test -count=1 ./internal/services/identity ./internal/automation/nodeverify ./internal/automation/orchestrator/guest/...
```

1. 在隔离工作负载中核实原 Pod 的 UID、令牌受众、Node Lease 和投射权限。替换 Pod 或重放旧响应应被拒绝。
2. 使用有效窗口执行停启并在停机后重启管理控制器。只应存在原停启操作。核对新 BootID、原 Node UID、平台回读、撤销、探测及签收摘要。缺一项都不得完成。
3. 发起缩容。只有 CAPI 已选中且持有原钩子的 Worker 可获得取消证据。移除钩子后不能重新发放该证据。

平台与来宾副本都可读时，若原机配对仍有效并已授权删除，维护流程会保留该配对，等待机器控制器核对并移除平台副本。投射卷可能晚于 API 更新。只有与当前节点和投递记录相符的配对才能进入站点协调流程，机器控制器在检查和移除时仍要重新核对实时授权。旧配对不能授权关机。关机前必须重新采证，确认平台副本已不可读、来宾原通道仍可读，并在记录关机意图后核对同一份证据。

同一次登记核验可以使用当次验证的交付计划和租约。每次重新核验仍会访问目录，返回前再次检查租约、申请版本、登记版本和授权期限。直接来宾采证仍受 20 秒总时限约束。

单元和 envtest 不会启动真实 kubelet、执行真实平台停启或验证生产入口。上述现场步骤需要双端交付验收。
