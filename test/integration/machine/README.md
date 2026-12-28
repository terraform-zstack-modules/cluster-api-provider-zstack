# 双平台机器协调契约

## 验证方法

在仓库根目录使用项目锁定的 Go 工具链和 envtest 二进制，按 Makefile 的测试配置设置 `KUBEBUILDER_ASSETS`。本组测试启动独立的临时管理 API 和 etcd，安装仓库 CRD 及锁定 CAPI 模块的 Cluster、Machine、KubeadmConfig CRD。禁止连接现有集群。测试结束自动停止 envtest 及本地测试服务。

```sh
go test -count=1 -v ./test/integration/machine
golangci-lint run --config config/golangci.yml ./test/integration/machine
```

每个子测试使用一个共享会话池，按登记连接选取 Cloud 或 ZSvirt 能力替身。两项目使用相同的机器名、连接 Secret 名和节点地址。控制器持久化预分配 UUID 后，在另一项目放入相同 UUID 的保留实例。每次机器协调都校验未选项目的登录、注销、权限检查、查询和写入计数以及实例库存没有变化。

| 验收条件 | 用例 | 通过判据 |
| --- | --- | --- |
| AC1 单一后端 | lifecycle 下三种项目组合 | 双平台及同平台不同项目都使用原始绑定。每次写入前从管理 API 独立回读声明。每个目标创建和按策略回收各一次，同 UUID 的其他实例与根盘保留 |
| AC2 正常供应和回收 | lifecycle | Cloud 同步完成且不轮询。ZSvirt 轮询创建任务，异步销毁有独立任务 ID。核对 providerID、NodeRef、Node UID。库存不可见、根盘变化或仅有成功回执均保留终结器，直到原 VM 和根盘确认进入回收站 |
| AC2 取消边界 | cancel before submission、cancel in flight | 未提交取消时无平台调用。直删基础设施对象、创建任务处理中、缺少 VM 证据都不能触发销毁。CAPI 进入等待基础设施删除阶段后仍需核验归属 |
| AC3 连接和任务隔离 | lifecycle、cancel in flight | 更新凭据先撤销旧会话再登录。改指另一连接时零平台请求。ZSvirt 创建任务过期后按原项目与预分配 UUID 复查 |
| AC3 中断恢复 | lost receipts and restart | 创建和删除回执丢失后清空状态、重建协调器及会话池。已消费的引导 Secret 缺失时只读恢复。权限撤销或归属冲突时无写入，恢复后不重复提交 |

## 验证边界

真实执行两个协调器、会话池、绑定、引导引用检查、VM 服务和任务状态机。测试注入受信登记、外部入口验证和内存平台会话。上游 CAPI 删除条件、NodeRef、工作负载节点和平台库存由测试驱动。仅使用合成凭据和无敏感信息的探针。

本组不验证生产登记文件、网关或 SDK 请求与响应，也不证明实际网络可达、节点入群、排空或物理回收。真实环境仍需逐平台独立验收。平台替身只提供按策略回收，未开放彻底清除、共享网络和镜像删除操作。
