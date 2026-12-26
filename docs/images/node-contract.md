# 业务节点镜像交付契约

**Ubuntu 24.04 LTS 已在隔离 KVM 环境通过离线制镜、初始化与加入验收。** 试制采用 x86_64、传统 BIOS、VirtIO、containerd 2.2.1、Kubernetes v1.37.4 和 Calico v3.33.0 物料。Rocky Linux 9 保留为未验证候补。下文只涉及 kubeadm 业务节点，管理面 K3s 另行计量。

- 运行时验收核对了 9 个安装包和 11 个容器镜像，验证了 CRI 沙箱、非特权探针、错误映射拒绝及模板身份清理。
- 两台 NoCloud 克隆由同一只读盘完成初始化、加入和重启。临时 API 核对了两台节点的身份，空引导、截断引导、过期凭据与加入中断均未生成额外节点。
- 本轮未通过这些演练验证平台导入、真实 User Data 传递或跨节点 Pod 通信。目标平台启用条件见[镜像目录](node-catalog.md)。

## 来宾 CPU 要求

此版本的 Calico 初始化程序要求来宾支持 x86-64-v2。启用节点规格前，核实目标虚拟 CPU 暴露的指令集。仅核对宿主机型号或镜像的 x86_64 架构不足以放行。通用 qemu64 模型可能导致 `upgrade-ipam` 以退出码 1 重启，即使镜像已经预载、CNI 对象已经创建。

在隔离环境选用满足要求的虚拟 CPU，验证初始化容器正常退出、节点 Ready 及跨节点探针。若采用宿主机直通，先确认测试宿主机能力和迁移限制。不要为单个集群修改共享平台的全局 CPU 设置。

## 候选和证据

下表按 x86_64、传统 BIOS、VirtIO 磁盘及网卡筛选。公开资料核对于 2026-12-26，发行目录会滚动更新。发布时须记录实际下载的固定构建号、签名验证结果和文件摘要。

| 检查项 | Ubuntu 24.04 LTS | Rocky Linux 9 | 放行前需要的证据 |
|---|---|---|---|
| 基盘和内核 | [Noble amd64](https://cloud-images.ubuntu.com/releases/noble/release/) 有云镜像与包清单，[24.04 GA](https://ubuntu.com/kernel/docs/reference/hwe-kernels/) 为 6.8 系列 | [GenericCloud Base x86_64](https://download.rockylinux.org/pub/rocky/9/images/x86_64/) 提供 QCOW2、校验文件及签名，[9 系列](https://docs.rockylinux.org/releases/) 为 5.14 系列 | 从所选基盘读取真实内核版本。在隔离环境以 BIOS 冷启动，验证根盘可挂载、VirtIO 网卡可识别，复核 initramfs 驱动 |
| cloud-init | 从 amd64 manifest 核对 deb 版本及启用的数据源 | 从目标 GenericCloud 的 RPM 清单核对版本及数据源 | 本地用 [NoCloud](https://docs.cloud-init.io/en/latest/reference/datasources/nocloud.html) 对两个克隆分发不同 instance-id，重启不重复首启。目标平台的元数据和 User Data 另行验证 |
| CRI | 锁定 containerd、runc 的 deb 来源和依赖 | 锁定对应 RPM 及 SELinux 策略依赖 | 按 [Kubernetes 运行时要求](https://kubernetes.io/docs/setup/production-environment/container-runtimes/) 验证 CRI v1、cgroup v2、kubelet 与运行时的 systemd 驱动一致，实测离线 Pod 沙箱 |
| kubeadm | 走 [Debian 安装路径](https://kubernetes.io/docs/setup/production-environment/tools/kubeadm/install-kubeadm/)，冻结 apt 仓库和包版本 | 走同页 Red Hat 路径，冻结 RPM 来源和版本 | 对目标次版本核实包可得，按本项目策略锁定 kubeadm、kubelet 和控制面同一补丁。检查确切配置下的 kubeadm config images list 与 CRI 清单 |
| CNI | [Calico 3.33 证据摘要](../../test/images/node-contract/fixtures/calico-3.33-evidence.json)记录了 Ubuntu 20.04 及以上、内核至少 5.10，测试覆盖 Kubernetes 1.37 | 内核系列达到该版本下限，文档列出 RHEL，Rocky 仍需独立验证 | 验证所选模式需要的内核模块、NetworkManager 接口管理、主机防火墙、MTU 与封装路径。离线检验初始化及常驻镜像，实际验证跨节点通信 |

**证据版本。** 2026-12-26 核对的[官方系统要求](https://docs.tigera.io/calico/latest/getting-started/kubernetes/requirements)标明 Calico 3.33。该网址随发布滚动更新，复核本轮选型以本地 3.33 摘要为准。变更候选版本时另存对应摘要，保留历史依据。上游测试范围不能替代目标基盘、内核模块和网络模式实测。

**选型与撤回。** 镜像负责人提供固定基盘、启动记录和 cloud-init 包清单，发布负责人核验目标补丁与全部依赖来源，网络负责人确认 Calico 模式及 MTU。本轮仅试制 Ubuntu 组合，网络参数仍需在目标环境核验。缺件时记录缺失包及版本，待补齐同来源、同架构证据后复核。若 Ubuntu 无法通过，撤回后再独立评估 Rocky。Cilium 仅作备选，切换时重新验证。试制通过后还需以下逐级验收。

## 从构建到启用

| 记录与责任 | 必需内容 | 放行条件 |
|---|---|---|
| 候选输入 `buildInput`，镜像与发布团队 | 系统来源、修订、校验摘要、架构、固件、设备、引导数据源、组件精确版本及依赖清单摘要 | 任一来源不可追溯、组合未核准或关键包不可得，停止制镜 |
| 构建输出 `buildOutput`，Packer | 制品版本、构建来源、输入清单摘要、QCOW2 虚拟容量、压缩文件实际字节数及其 SHA-256、清理和双角色结果 | 从同一只读盘分别初始化及加入成功，冷启动无外部拉取。待导入时保留构建结果，禁止启用 |
| 平台导入 `platformImport`，平台团队补录，Provider 复核 | 按平台、命名空间、`connectionID`、项目、架构、制品版本唯一查找，核对来源摘要、目标 ID 与可见性 | 结果唯一且与已验收文件一致才可在该作用域启用。撤回、换盘或记录冲突时停止新建，既有实例保持原绑定 |

解析时比对[当前登记](../design/connection.md)、[目录](../../test/fixtures/admission/cloud.json)和导入记录中的 `connectionID`。任一缺失或为空返回 `ConnectionIDMissing`，不一致返回 `ConnectionIDMismatch`，禁止按同名 Secret 或项目回退。凭据版本不参与镜像查找。轮转后仍须重新验证权限和镜像可见性。

依赖清单应逐项记录版本、来源和摘要。`buildInput.dependencies` 中每项的 `source` 指向对应版本及架构的固定来源，缺失或空白时返回 `DependencySourceMissing` 并定位到该项的 `source`。样例使用虚构的 `packages.invalid`，仅供字段核对。实际构建需验证来源和摘要。离线镜像清单包括控制面、etcd、CoreDNS、Pause、kube-proxy、CNI 初始化和常驻容器，以及内部验收客户端、服务端。清单摘要用于关联构建，不能替代逐项核验。虚拟容量取磁盘元数据，压缩字节数取最终文件长度。更换任一输入均需重新计算摘要，重复验证受影响的阶段。

`roles.init` 和 `roles.join` 仅表示使用方式，两者必须引用同一制品版本和同一文件摘要。每台实例由独立的有效引导数据决定角色。没有有效引导时禁止自行建群。封装前清除构建密钥、机器身份、cloud-init 缓存和历史集群状态。构建记录不得附带凭据、加入材料或现场标识，真实导入映射存放在受控环境。

## 样例走查

[候选清单](../../test/images/node-contract/fixtures/candidates.json)保留试制前的筛选快照，当前进展见本文开头。[合成制品](../../test/images/node-contract/fixtures/artifact.json)仅演示 Cloud 的 team-a/demo 在 project-a 下的交接，包版本、摘要、容量、验证结果和标识均为虚构。任何标有 synthetic 的记录均不得用于实际启用。

[判定表](../../test/images/node-contract/fixtures/cases.json)每行从原始合成制品重新开始，按 JSON Pointer 执行 `patch`，空数组表示制品不变。查找上下文默认取[连接夹具](../../test/fixtures/connection/policy.json)的 `profiles.cloud`。`lookupChanges` 只覆盖当次查找上下文，保留原目录和导入记录。轮转用例沿用 `cloud-rotate-same-project` 的成功复核前提。同名重登记用例只改变连接 ID，验证旧映射被拒绝。比较预期阶段、原因和字段。每个拒绝或等待结果对应零次建机请求。移除整个导入段后，构建与双角色信息仍应完整。正例只代表合成契约一致。
