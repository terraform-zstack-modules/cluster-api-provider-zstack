# 独立 API 入口租约

[分配器](../../internal/automation/lease/lease.go)只分配管理员预置的单个 IPv4 与 TCP 6443。保留的是独占使用权，前端、监听器和外部预留始终归原所有者。不得从首机地址推导入口，也不得自动转换已选模式。

| 平台 | kube-vip 现场结论 | ExternalTCP |
| --- | --- | --- |
| Cloud | [Blocked](../acceptance/vip-cloud.md) | 仅在本端授权项目与网络的监听器证明和提供方库存均有效时分配 |
| ZSvirt | [Blocked](../acceptance/vip-zsvirt.md) | 使用 ZSvirt 独立读回，不能沿用 Cloud 的证明 |

`VIPReport` 可只读查询两端结论。任何平台请求 KubeVIP、未知平台或策略模式不符时，在建机前返回 EndpointModeBlocked。现场阻塞不代表永久不支持。即使更新站点数据也不能自行解禁，重新签收后才能修改代码。入口与成员权限另见[入口矩阵](endpoint-matrix.md)。

## 可信输入

所有副本使用同一个管理集群和固定的管理命名空间。管理员预建下列 ConfigMap，统一使用 `data["records.json"]`。租户没有读写权限。管理器仅需 get 三个对象和 update 账本，使用直连 Reader。IPAM 与提供方库存须由独立受信来源刷新，分配器不能写入这两份数据。管理端接线时按对象名授权。

| 对象 | 内容与签发责任 |
| --- | --- |
| capz-address-ipam | 以规范 IPv4 为键的 [Reservation](../../internal/automation/lease/lease.go)。网络管理员确认独占预留与监听器归属，签收 TLS 透传、SAN、管理和节点双向路由、后端健康路径及成员委托。revision 标识此轮委托，改派时即使地址和前端标识不变也必须使用新值。 |
| capz-address-inventory | 同一 IPv4 为键的 Observation。提供方观测器核实当前项目的真实库存、地址占用和发布者，记录自己的 revision 和对应委托的 reservationRevision。禁止把未返回、超时或空响应解释成空闲。 |
| capz-address-leases | 初始值 `{"revision":0,"holds":{}}`。仅分配器写入。所有策略、项目、命名空间、地址池和平台共用。损坏、丢失或容量不足时停发，保留在用记录并从可信备份恢复。禁止空账本覆盖在用状态。 |

两份证明中的平台、服务版本、稳定连接 ID、账号、项目、网络、模式、地址端口、预留、前端、监听器及所有者必须一致。时间使用 RFC 3339。初次申领需要 noOtherUsers 和 publishersAbsent 均为 true，publisher 及 fenced 为空。已绑定时允许 publisher 精确匹配本申请、Cluster 和基础设施的三个 UID。核验[审批](../../internal/automation/approval/README.md)读回的 Basic L3 范围与授权池，排除 DHCP、网关、广播、网络地址及其他占用。仅查空闲地址不能代替预授权。管理命名空间内存放的是标识和限时凭据核查结果，不能写入密钥。

## 调用与恢复

1. 给申请加终结器，取得 `approval.Resolver.Prepare` 的可信 Plan。将同一 Resolver 注入 [Manager](../../internal/automation/lease/store.go) 的 Authority。调用 Reserve，按申请 UID 原子记账，之后才能把 `Lease.Approval()` 传给 ForSubmission。CAS 冲突重读账本和授权。写入结果未知时按原 UID 重试，不能改选地址。即使预留过期、凭据撤销或池发生变化也不会自动回收旧记录。
2. Submit 的调用方在受保护存储中将原申请 UID、原声明和 Submit 回执绑定。仅在回执 ClusterUID 与成功读回七对象所得 Submission.ClusterUID 一致时，用原回执 Request 摘要作为 Declaration，连同原申请 UID 与 Submission 调用 Bind。不得从申请状态或对象注解自行拼出回执。分配器独立回读 Cluster、ZStackCluster 的 UID、引用、地址、项目、连接、网络与交付注解，固定双 UID 后才按 [登记算法](../../internal/registration/external.go)生成 externalID。预留范围使用本地址的 /32。受托成员控制器每次写前用 Current 重验并调用已绑定的 Target()，还须核实实时监听器版本、授权与健康。租约本身不授予写权限。
3. 申请删除时，Retiring 在保留终结器的前提下读原绑定，不依赖策略仍生效。先停止供应和所有发布写入，追完未知任务，摘除本申请成员，确认旧发布者退出并对账实际资源。提供方须在删除和最后一次绑定之后再次观测，证明无占用、无发布者，且 fenced 精确对应原三 UID。未完成绑定时后两个 UID 留空。Release 要求 Cluster 与 ZStackCluster 均已不存在，只删除原账本项。保留借用前端、外部预留和其他成员。旧围栏不得直接用作下一轮的可用证明。申请的最终保护只能在全部清理完成后解除。

## 验证范围

配置仓库指定的 KUBEBUILDER_ASSETS 后运行 `go test -count=1 ./internal/automation/lease ./internal/automation/approval`。使用独立 envtest API、真实 CRD 与并发客户端，模拟审批源、IPAM、库存和交付回执。覆盖最后地址竞争、响应丢失、客户端重建、过期、重复委托、错误归属、注解不符和安全回收。未执行真实平台监听器变更、TLS 切换或工作集群端到端测试。
