# 自动交付的缩容与取消

此适配器为 [pool](../../pool/README.md) 和 [retirement](../../retirement/README.md) 提供受限原件读回和操作。管理器只通过 Gateway 查询原机器、标签和根盘。现场授权和观测要求见[站点签发器](../issuer/README.md)。

## 接线

- 预置独立受保护的空 ConfigMap `capz-cancellation`，将 UID 填入站点的 CancelUID，仅允许管理进程 get、patch。记录按 Request UID 和双 Cluster UID 绑定。每台机器保留原操作、节点、引导修订、BootID、系统 UID、批准 ID、排空及摘除结果。保留 Gateway 回执、capz-resizes、capz-cleanup 和探针记录，直至回收核实结束。
- 身份域独立授权 `capz-guest-evidence` 中的 AllowRead、AllowCancel 和明确窗口。删除原标签还须 AllowRemove。AllowRetire 与独占根盘、Delay、保留策略及外部后端策略均需核实。整集群取消要求入口摘除后仍有经过验证的控制面管理通道。仅修改平台 API 传输协议不能替代管理通道或证书校验。
- 管理器需按原管理域读关联系统和租户对象，按 UID 和资源版本修补本方 Machine 注解、删除原 Cluster 和残存派生对象。缩放身份仍只操作 scale。独立站点签发身份需读取 MachineSet，按控制关系验证受管 Worker。保护管理器角色，RBAC 的 patch 权限本身不限制注解路径。

## 运行与复核

1. 缩容先检查登记、原池、当前 Worker 和独占根盘，再给本池 Worker 添加 `pre-terminate.delete.hook.machine.cluster.x-k8s.io/capz-retirement`，值为各自 Machine UID。CAPI 选中目标并上报 WaitingForPreTerminateHook 后，复核原缩容回执、Finalizer、窗口、节点、停启和撤销证明。只有选中目标进入取消取证，证据完整后解除本方注解。未选中的注解在池稳定或取消时移除。不要手动清除其他控制器的 hook。
2. 删除申请时保留登记和地址。先等待创建授权与在途会话清退，逐项核实原任务、角色、根盘和探针结果。对每个已注册节点执行受限 drain，保留静态 Pod 和 DaemonSet，遵守 PDB。摘除原监听器成员，再核实停止投递、原标签、失效凭据以及受保护的双通道取证。来宾失联、凭据仍有效、通道仍可读、窗口过期或探针未回收时保留保护，禁止补写成功状态。
3. 终结时核对历史退役认领、原机器消失、VM 和根盘均已进入回收站。撤销登记后只复核已有原件，等待派生授权退出及独立的地址释放证明。地址和额度管理器必须各自确认释放，方可移除请求终结器。空列表和查询失败不能替代退役证据。

若取消时本地创建记录已认领或拒绝，却没有可用的平台回执，管理器先核对原申请、机器和专属 Gateway 路由，再尝试在原日志命名空间封存操作 ID 和 VM UUID。两个不可变键均属于本次取消，且没有任务或实例证据时，管理器才能将该认领转为拒绝，交由 CAPI 正常删除。单键封存可以重试。已有派发认领、缺少原投递版本的旧认领以及证据冲突均会阻止此路径。保留原 Gateway 日志命名空间及其 `capz-claimed-*` 记录，不要删除或切换日志以解除阻塞。

每次核查都要求全站点日志为空。其他读取暂时占用凭据时最多等待三秒，读取失败或超时仍会阻塞。回收版本比较只忽略已经重新验证有效的许可续期时间，保留原审批、动作、载荷、日志证据期限及站点身份。观察前后的有效许可集合发生变化时重新核查。

交接摘要保存在原 `capz-cancellation` 账本，绑定原申请、节点、启动身份、交付版本、根盘、任务、审批和核验时仍有效的双通道文件。原文件到期后仅供核对历史交接，不续期、不重新签发。进入删除的机器仍须通过 `ConfirmHandoff` 实时核对工作集群身份、节点租约、原标签不可读、投递停止、隔离和凭据撤销。整群退场使用原控制面私有地址，缩容复核待完成的原缩容记录。平台会话内的 `RecheckHandoff` 仅直读管理端，核对原授权、交接和刚查到的独占根盘，防止嵌套借用会话。任一原件缺失、身份变化或现场复核失败均保持终结器。升级前已进入删除且没有交接摘要的旧机器不能自动补签。

测试可运行 `go test -count=1 ./internal/automation/orchestrator/lifecycle ./internal/automation/orchestrator/issuer ./internal/automation/gateway ./internal/automation/pool`，需按仓库约定提供 envtest。定向测试覆盖合成回执和 Kubernetes API，双端现场与完整端到端交付单独验证。
