# 业务集群声明与预检

[Cloud 1+2 样例](../../test/fixtures/admission/cloud.json)描述受信管理员在 `team-a` 创建 `demo` 的输入。所有标识、配额、版本和摘要均为合成数据。这里定义模板输入与预期行为，实际提交使用 Kubernetes 对象。字段名供模板和测试定位，不能直接把样例作为 CR 提交。

## 声明如何落到对象

样例中 `request` 的字段均必填。主体取自认证上下文，目录、管理网段、地址预留、项目权限及配额由受信端核验。客户端不得自报验证结果、平台凭据或资源归属。

| 输入路径 | 目标和写入边界 |
|---|---|
| namespace、name | Cluster 的命名空间与名称。相关对象和 Secret 引用均在同一命名空间。名称与命名空间确定查找键，UID 由 API 分配 |
| platform、project、connectionSecret | Cluster 的基础设施引用指向 ZStackCluster。其规格保存后端、项目和连接引用。受信端从已登记连接解析 `connectionID`，与目录和导入记录逐一比对，禁止从请求自报。绑定后不允许换平台、连接身份或项目，同项目凭据轮转见[连接契约](connection.md) |
| network.id、network.nodeCIDR | ZStackCluster 选择项目内网络，按平台读回的实际网段核验。两个机器模板的网卡均指向此网络 |
| network.podCIDR、network.serviceCIDR、network.cni | Cluster 的 Pod 和 Service 地址池及匹配的网络插件清单。管理网不写入业务集群 |
| endpoint.mode、host、port | ZStackCluster 记录地址策略。原型预留首台独占地址，业务 API 端点与 kubeadm 证书 SAN 使用同一地址。预留不明、地址占用或路由不通时阻塞 |
| kubernetesVersion | Cluster 引用 KubeadmControlPlane。控制平面与 MachineDeployment 工作节点模板采用同一补丁版本 |
| controlPlane.replicas、workers.replicas | 分别写 KubeadmControlPlane 和 MachineDeployment 的期望副本。工作节点经 MachineSet 生成 Machine，引用 KubeadmConfigTemplate 加入 |
| nodeRelease、各角色的 offering 和 rootDiskGiB | 从[节点目录契约](../images/node-contract.md)解析唯一镜像。为两个角色各建一个 ZStackMachineTemplate，写入同一镜像 ID、各自规格和根盘策略。规格与显式 CPU、内存二选一。模板变更创建新版本 |
| 每机派生值 | KCP 与工作池的基础设施引用分别使用对应模板。CAPI 为每台 Machine 克隆 ZStackMachine。每机引导引用、VM UUID、providerID、任务、观测地址不得作为模板输入 |

成功场景的期望拓扑是 1 个 Cluster、1 个 ZStackCluster、1 个 KCP、1 个工作池、2 个基础设施模板，后续协调产生 3 对 Machine 与 ZStackMachine。预检阶段不会创建 VM。控制平面执行初始化，两台 worker 使用各自的加入材料。

## 判定顺序

1. 先核对调用主体、命名空间和对象归属。已存在同名对象时按下节处理，避免异主通过更改副本触发更新。
2. 校验必填项、类型、整数副本及配额。本原型只验证单控制平面，1+2 是正常验收样例。当前单工作池的创建和扩缩都要求 `workers.replicas` 为至少 1 的整数。零或负数返回 `InvalidReplicaCount`，定位到该字段。创建时不提交集群，缩容时不改期望副本、不触发排空。删除集群走独立流程。工作节点可用槽位 4 仅是夹具输入。不得据此推断平台上限。
3. 解析规范 IPv4 CIDR，比较管理、节点、Pod 和 Service 网段的完整地址区间。两个闭区间有公共地址就拒绝，首尾恰好相邻允许。端点须在本例节点网络内，能独占绑定，端口为 6443。
4. 在相同平台、连接、项目下核对版本、镜像、架构和 CNI。只有目录证据完整、连接及网络预检通过才能继续。样例假设 Ubuntu 24.04、x86_64、BIOS、VirtIO、containerd 和 Calico 的组合已在虚构目录登记。真实组合缺证据应阻塞。

## 复核方法

[判定表](../../test/fixtures/admission/cases.json)的每一行从原始样例重新开始。将 `set` 的点路径覆盖到 request，`contextSet` 只改模拟上下文。失败应定位到 field，原因见 result。所有预检行的建机请求数均为 0。结果名是评审用语，最终错误需映射为标准 API 状态与字段原因。

| 对照组 | 应观察到的边界 |
|---|---|
| valid、adjacent、nested、same | 原网段和相邻网段通过，子网包含或范围相等均拒绝 |
| pod-node、service-node、management、malformed、wrong-subnet | 分开定位跨网冲突、格式错误和入口网络错误 |
| zero-control-plane 至 quota | 分开报告非法数量、原型不支持的拓扑和配额不足 |
| empty-version 至 missing-release | 区分缺失、未知版本、不兼容、未验证和无映射 |

`resize` 以已有 2 台 worker 的工作池为起点，每行独立校验目标值和受理后的期望副本数。缩到 1 台仍需遵守驱逐保护。单 worker 仅能做降级验证，不能据此签收 1+2 跨节点验收。

提交用例假设两个主体均获准在 team-a 提交，operator-b 仅用于模拟异主，不继承其他夹具中的身份授权。无提交权限者在归属判断前即被拒绝。原声明已存在，按相同命名空间、名称与已认证归属读取最新对象。相同主体重放同一规范化声明，沿用原 UID，只补确属原请求的缺件。不得把规格变更当作重放。异主同名即使改了副本也仅报名称冲突，不向调用方透露原 UID 或归属。由具备检查权限的测试者比较 `initial` 和 `expectedAfterEach`，确认没有新集群、额外建机或原对象变更。

这些样例用于契约走查。准入校验、并发提交及真实云端写入计数需在对应实现中另测。
