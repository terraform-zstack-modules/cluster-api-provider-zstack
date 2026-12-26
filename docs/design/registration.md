# v0.1 Cloud 管理员登记

管理器默认拒绝 Cloud 操作。此版本仅开放 `managed` 首控制平面预留地址，固定为 IPv4 和端口 6443。外部入口、其他平台及销毁授权尚未接入此配置。登记只授予选定集群使用指定连接和物料的权限，不能代替在线项目权限检查。

## 配置与轮转

1. 按[连接契约](connection.md)由管理端认证租户并隔离命名空间。禁止租户直接修改管理端登记、CA、凭据、控制器身份和受保护元数据。创建 CAPI Cluster 和 ZStackCluster 后核对两者 UID 与双向引用。尚未登记时允许对象存在，协调器按退避重试，不应读取 Cloud 凭据或尝试登录。
2. 从[合成格式样本](../../internal/registration/testdata/registration.json)了解字段。样本已过期，所有标识、容量、摘要及核验值均为虚构。由平台管理员使用下表列出的独立证据生成新 JSON，将其作为仅管理员可更新的受控 Secret 卷挂载到管理器，设置文件模式 0444 或 0400、挂载只读，避免使用不能自动更新的 subPath。管理器参数指定绝对路径，例如 `--registration-file=/etc/capz/registration.json`。文件只允许普通文件、最大 1 MiB、无写入位。不要把现场配置或 Secret 内容写入仓库。
3. 原子替换文件。协调器在后续核对时重读，更新可能受卷投射和退避延迟影响。缺失、过期、未知或重复字段、冲突登记均不放行。登记变化后，旧协调上下文在下一次授权核对失效，等待重新核对。已提交的请求仍需按原绑定查询，不能假定撤销登记能够中断在途操作。相同后端轮转 Secret 时保持 connectionID，改指后端或重新登记必须换新 ID，不得转移既有集群和机器的绑定。

## 登记依据

| 字段组 | 管理员必须核实的事实 |
| --- | --- |
| tenant、namespace、clusterName、clusterUID、infrastructureUID | 已认证主体获准使用该命名空间和集群，两个 UID 对应当前 Cluster 与 ZStackCluster，重建后重新核验 |
| connectionID、project、accountUUID、endpoint | 不可复用的连接身份和已核实的账户项目映射，地址只含 HTTPS 源站及可选端口，不带路径、用户名、查询或片段 |
| connectionSecret、caSecret | 同一命名空间的不同 Secret，前者的 credentials 为包含 accountName、userName、password 的 JSON，后者的 ca.crt 为校验链。凭据仅由身份池读取 |
| networkID、imageID、controlPlane、worker | 当前授权项目中可用的镜像、L3 和每角色规格。与 Machine 的版本、镜像、网络、offeringID 和根盘 GiB 逐项相符。此版本不放行自由填写的 CPU 和内存 |
| reservation、validUntil | 独占预留记录、静态 IP 授权、路由与 SAN 证据。管理、节点、Pod 和 Service 网络互不重叠。Cluster 显式声明单一 Pod 和 Service CIDR。失效时间为全部授权及预留中最早的截止时间，采用 RFC3339 |
| evidence.serverVersion、sdkVersion、profileVerified、protectedBindings | 该发行版与锁定 SDK 已核实，账户子用户、配额、权限、独占 UUID 及不可伪造的所有权保护已验证。普通用户标签不能单独作为凭证 |
| evidence.kubernetesVersion、architecture、nodeRelease、imageDigest、roleReportDigest、importVerified | 核对[镜像目录](../images/node-catalog.md)的独立发布记录、双角色报告和目标导入证明。登记对应的制品为 x86_64、Kubernetes v1.37.4 |
| evidence.metadataIsolated、deliveryVerified、maxBootstrapBytes | 按[投递与身份核验](../../test/bootstrap/cloud/README.md)复核该连接、网络、镜像与实测原始字节上限。小样本成功不能推定更大载荷或跨机隔离成立 |

文件中的证据是受信管理员对已核实事实的声明。管理器不下载镜像复算摘要，不根据用户声明自行签发证据。在线调用仍通过受限 TLS、精确账户、完整 API 类名和网络服务检查。首轮集群预检可在 Machine 创建前返回预留地址。真实建机须先在 Kubernetes 持久化机器绑定和首机意图，再核对唯一首机，避免凭 IP 或空查询认领。

## 离线验证

执行 `go test -count=1 ./internal/registration ./internal/services/cluster`。使用临时只读登记文件、合成对象和本地 TLS 替身验证拒绝、更新、权限映射及无首机预检。无需现场连接或真实凭据。
