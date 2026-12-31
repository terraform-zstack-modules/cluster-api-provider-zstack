# 取消与退役

管理控制器收到删除中的原申请后调用 `Reconciler.Reconcile(ctx, approval.Target)`。每次只推进一个阶段，状态从受保护的回执和当前观察重算。只有 Done 才可结束，其他结果都需保留保护并重新读取。错误与超时不等于写入未发生。

## 管理进程接线

- 注入直读管理 API、17.4 的 registration.Reconciler、19.4 的 cleanup.Publisher、lease.Manager 和 approval.Resolver。取消不重新调用 Prepare 或创建入口。没有提交记录时，独立确认停止供应、没有进行中提交、没有自有原件，才能设置 NoSubmission。若已提交部分对象，使用 History.Objects 的实际 UID，不能按名称推断。首次绑定双 UID 前也应核实部分对象和迟到请求。
- Source.Observe 必须以受保护的申请 UID 和所有者为根，在同一版本返回授权、完整创建历史 Originals、按操作号独立读回的 Machines、全量盘点的 Unexplained、保留项和资源清理事实。每次变更递增 Revision，授权时间不可随读取延长。不能根据当前 Machine 列表、用户状态、空响应或查询失败构造“零残留”。未提交只接受持久化拒绝或已封存的未投递认领。已提交的任务持续按原任务号查询，未决、同名重建、身份失效或快照冲突停止写入。
- Source.Apply 只允许指定申请、原始机器和当前阶段。写前重查权限与修订，在对应执行器持久化唯一认领。Fence 停止供应和旧会话，保留下述独立授权。Drain 调用 NewDrainer 的 Advance，以工作集群 kube-system UID、原 Machine/VM、ProviderID、Node UID、BootID 和租约认证。按原节点 cordon，使用有 UID 和版本前置条件的单次 policy/v1 Eviction。PDB、未决删除和不确定存储须等待读回。只跳过已核对的镜像 Pod 和 DaemonSet。CAPI 自身排空保护仍须启用。
- Detach 委托 frontend.Controller.Retire 仅摘除原成员。Isolate 隔离并停止投递，Revoke 使旧信任失效，保持管理端取证通道。任一操作不能用写回执替代完成证据。Collect 在节点存活时预先发布 Cancel 证明，过期或失配时重新采集。Clear 只通过既有引导清理和受批维护路径处理，执行后使旧证据失效以便重新挑战。两侧均不可读且隔离和凭据失效后才能交接，不得为已删除或失联节点补签。
- 整群删除在最后一次复核后调用 Source.RecordHandoff。按原取消账本版本一次写入全部存活机器的交接摘要。任一证据过期、冲突或写入结果不明时保留 Cluster，下一轮重新读取。确认写入后再检查时限，按原 UID 和版本删除 Cluster。单机缩容在 CAPI 选定目标通过排空检查后，先封存该机交接摘要再解除本方 hook。
- 机级 VM 销毁由已有 CAPI 退役协调器独占。Observe 在授权有效时调用 Confirm，将 Gateway 受限 ReadOriginal 的 Recycle 投影作为解码结果。20.4 在管理侧传入读取 Result.Recycle 的函数。旧网关缺字段则保持阻塞，禁止退回平台管理员直连。每台 VM 和独占根盘都须按原 RetireClaim 核对 Destroyed/Deleted，连同旧机器证据持久化后才允许撤权。Prune 按已知 UID 对账剩余派生物，Withdraw 撤掉原登记版本，Close 清退自有探针及派生授权。不可删除外部前端、网络或用户数据盘。最后释放地址、节点额度，并带乐观锁移除原申请终结器。

## 验证范围

设置 KUBEBUILDER_ASSETS 后执行 `go test -count=1 ./internal/automation/retirement ./test/integration/auto-retire`。测试用独立 Kubernetes API 验证取消、部分提交、重建、终结器、cordon 和 PDB 驱逐。注册、任务、授权和资源清单使用合成输入。管理控制器、真实云端 VM 与端到端交付另行验证。
