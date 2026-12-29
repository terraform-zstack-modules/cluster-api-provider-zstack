# Cloud 集群提交预检

[声明](../../internal/delivery/testdata/request.json)只包含集群规格。[审批样例](../../internal/delivery/testdata/approvals.json)展示受信管理员独立准备的 JSON 格式，已过期且标为合成数据。不得通过延期或取消合成标记将样例用于现场。实际审批放在访问受控的仓库外路径，遵循[提交工具说明](../../test/delivery/admission/README.md)。禁止将口令、令牌、kubeconfig、引导正文或原始现场数据放入声明、审批或回执。

## 审批材料

| 字段 | 取得方式与失效条件 |
| --- | --- |
| principal、principalUID、namespace、name | 在管理集群核实调用主体及目标命名空间和集群名。使用认证返回的用户名和 UID。ServiceAccount 必须有 UID，重建后重新审批。提交工具在线检查调用主体和操作权限。 |
| platform、project、connectionSecret、connectionID、connectionVerified、dataSource | 按[连接契约](connection.md)核对 Cloud 项目、命名空间内 Secret 引用与不可复用的连接 ID。核实 TLS、账户、版本、权限、引导投递与隔离后才能批准。此版本只支持经验证的 zstack 数据源。 |
| templateDigest、validUntil | 对本次交付的 cluster-template.yaml 原始字节计算 SHA-256，写成 sha256 加冒号和 64 位小写十六进制数。有效期取所有证据及授权的最早截止时间，格式为 RFC3339。轮转或过期须重新核实。 |
| controlPlane、workers、workerCapacity | 按项目可用资源核准各角色的 offering 和根盘 GiB。根盘不得小于制品虚拟容量。按此规格核定工作池总容量，含现有已分配槽位。原型只支持一台控制平面和至少一台 worker。 |
| network | 管理网、同一 L3 网络的全部 IPv4 分配范围与网关，以及额外非默认路由。没有额外路由时提供空数组。实测端到端路径 MTU 和 UDP 4789 通行性。VXLAN MTU 取实测路径 MTU 减 50，至少为 1280。 |
| endpoint | 提供独占预留编号、地址以及固定 IP 权限、路由、证书 SAN 和当前可用性。入口须落在唯一分配范围内，端口为 6443。按下文区分首次提交和重放。 |

## 制品和导入证明

按[镜像目录](../images/node-catalog.md)分别准备制品、独立批准记录和项目导入证明。管理员负责核验原始文件、报告和线上状态。程序检查审批内的字段一致性、目录唯一性和锁定的网络物料，不直接读取磁盘镜像或登录 Cloud。

1. 从节点构建结果填写 artifact。buildInput 记录上游基盘来源、修订及文件摘要。kernel 与 cloud-init 使用该官方云盘的锁定摘要和对应软件包清单中的版本，来源填写该文件 URL 并在片段中注明包名。containerd 和 runc 使用锁定的 deb 来源、版本与文件摘要。kubeadm、kubelet 使用 Kubernetes 补丁版本及对应 deb 来源和摘要。calico 使用 calico.yaml 的来源、版本与摘要。offlineImageListDigest 记录已核实的完整离线镜像清单摘要，不能用三个 CNI 镜像的子集替代。buildInput 和 buildOutput 的 lockDigest 均取完整 inventory.json 的 SHA-256。buildOutput.fileDigest 取最终 QCOW2 文件摘要。init 和 join 引用同一版本与文件摘要。
2. catalog.approval 固定发布版本、架构、补丁、构建修订、锁定摘要、交付盘摘要及双角色报告摘要。catalog.imports 取目标项目回读结果及导入记录。artifact.platformImport 与选中导入的作用域、连接引用、架构、版本、镜像 ID、交付盘摘要和可见性逐项一致。顶层 imageID 取管理员独立登记的目标 ID。平台显示名不参与查找。
3. 从同一发行版的 inventory.json 提取 inventory。将 platform 写入 architecture，值为 linux/amd64，制品架构仍为 x86_64。保留 kubernetes、materials 中的 calico.yaml 和 images 中该清单实际引用的三个镜像，保留每项 name、manifest、config。与[锁定材料](../../templates/addons/cni/lock.json)逐项比对，材料中的 sha256 保持原始十六进制格式。其余制品摘要使用带 sha256 前缀的格式。

## 首次提交和重放

首次申请要求 available 为 true，approvedClusterUID 为空。提交成功后，核实两个集群对象的 UID，再按[管理器登记](registration.md)独立授权协调。在线检查会重新核对权限、地址与绑定。

重放前重新读取预留和地址状态。已有受保护绑定时，approvedClusterUID 填入已核实的原 Cluster UID。绑定可能早于首机占用地址，此时 available 仍为 true。若地址已占用，只在确认属于本次绑定的首机后填写 false 并提供对应 UID。归属不明、他人占用或同名重建均停止提交。不能用请求中的地址证明归属。

运行 `go test -count=1 ./internal/delivery -run 'TestPreflight|TestAdmissionDecisionTable'` 验证[判定表](../../test/fixtures/admission/cases.json)、真实模板渲染和审批拒绝路径。预检不调用管理集群或云 API。提交与重放的在线检查另见[管理 API 测试](../../test/delivery/admission/README.md)。
