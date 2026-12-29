# Cloud 单控制平面引导模板

[默认模板](../cluster-template.yaml)使用 CAPI、KCP、CABPK 的 v1beta2 和基础设施 v1alpha1。模板生成 7 个同命名空间对象。KCP 管理首个控制平面，MachineDeployment 通过 MachineSet 和 KubeadmConfigTemplate 为各工作节点派生各自的引导配置。两份 ZStackMachineTemplate 使用同一镜像和网络，角色规格分别指定。模板不包含每机 Secret、实例 UUID 或可复用的加入材料。

## 输入与预检

将已发布的模板字节和已核准的变量表传给 `kubeadm.Render`。它使用 clusterctl 的 SimpleProcessor 处理变量，保留由来宾 cloud-init 处理的 Jinja 表达式。直接替换 YAML 会绕过本地检查。渲染结果仅适用于业务集群，对象提交到管理集群的指定命名空间。管理节点不执行这些 kubeadm 命令。

[变量样例](example.json)仅用于模拟。网络、镜像、首机规格和工作机规格 ID 分别由 32 个重复的 1、2、3、4 构成。样例假设管理网为 `192.168.178.0/24`，节点网为 `10.87.0.0/24`，Pod 和 Service 网段分别为 `10.32.0.0/16` 与 `10.96.0.0/16`。上线前按以下顺序核对。

1. 依据[声明契约](../../docs/design/cluster-input.md)和[连接登记](../../docs/design/connection.md)核实主体、命名空间、项目、网络、配额及角色规格。集群名、发行版和派生模板名均须满足 DNS 标签要求。变更不可变模板参数时使用新模板名。
2. 从[已验收目录](../../docs/images/node-catalog.md)取得发行版本和目标镜像 ID，核对 Kubernetes v1.37.4、预装 containerd、Calico 物料和两种角色的最小盘容量。初始声明由 API 分配 UID，随后在受控登记中绑定 Cluster 和 ZStackCluster UID、镜像、网络、规格及投递证据。未匹配前禁止供应。
3. 核实四个网段互不重叠，并在节点网独占预留首机地址。将该地址作为 `ZSTACK_ENDPOINT_HOST` 写入证书 SAN。端点策略为 managed，由基础设施协调器回填地址，CABPK 从 Cluster 取得同一端点和端口 6443。核实[元数据和投递能力](../../test/bootstrap/cloud/README.md)后才允许提供 `ZSTACK_DATASOURCE=zstack`。变量本身不能证明身份来源、隔离或权限。

## 每机引导

CABPK 生成带 Jinja 头的 cloud-config 和 kubeadm v1beta4 配置。首台使用 init，控制平面保留一致的后续加入参数，工作机仅用 join。来宾将 `v1.instance_id` 渲染为节点名 `node-{{ v1.instance_id }}` 和 kubelet 参数 `provider-id=zstack://cloud/{{ v1.instance_id }}`。没有外部 CCM，不设置 cloud-provider 参数。缺少身份来源、实例 ID 格式错误或运行时预检失败时停止引导。不得退回 IP、机器名或本地建群。

每机成功标记只表示该次 kubeadm 命令已完成。仍需核对受保护的 VM 归属、逐字相同的 providerID、Machine 的 NodeRef 和可信消费证据，再清理平台敏感副本并复查。不要保存引导正文。业务 API 可用后按[网络安装说明](../addons/cni/README.md)部署 CNI 并另验跨节点通信。

## 验收

从仓库根目录按[工具链说明](../../docs/development/toolchain.md)准备 envtest 并设置 `KUBEBUILDER_ASSETS`，运行 `go test -count=1 -v ./test/templates/kubeadm`。

| 测试 | 应观察到的结果 |
|---|---|
| TestGraph、TestServerAdmission | 两角色匹配同一镜像，所有对象引用闭合。envtest 使用锁定模块的真实 CRD，严格字段检查接受 7 个对象 |
| TestCABPK | 通过 CABPK 的转换和 cloud-init 生成器，在内存核对一份 init 和两份独立 join，节点名及 providerID 各不相同。模拟查询返回错误来源或空身份时，来宾预检退出 |
| TestRejectedInputs | 缺失变量、身份来源不符、非法名称和资源 ID、未锁定补丁、无效副本或网段重叠均无输出 |

默认测试按固定 Jinja 表达式计算预期值。增强验收需 Python 3 可导入 Ubuntu 的 cloud-init 模块，并将 `CAPZ_KUBEADM` 指向已验证的 v1.37.4 kubeadm 绝对路径。重复同一命令后，TestCABPK 额外调用真实 cloud-init 渲染器和 `kubeadm config validate`，通过管道传递合成材料。两种测试均未启动 CAPI 控制器或签发真实凭据，也不能证明云端投递、节点注册、网络就绪或敏感副本已清除。
