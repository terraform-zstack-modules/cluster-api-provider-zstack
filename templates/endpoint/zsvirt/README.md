# ZSvirt 独立 API 入口

仅用于[独立入口矩阵](../../../docs/design/endpoint-matrix.md)中的管理员预置 TCP 监听器。前端地址归管理员，端口固定为 6443。业务实例通过 DHCP 取得其他地址。平台连接只读查询网络和成员归属，对监听器的成员授权由外部管理端单独核验。

## 接入步骤

1. 在经过版本核验的专用项目中使用受信 TLS 连接。Normal 账号使用 `NewAccountLifecycleOpen`，将 `org.zstack.header.network.l3.APIQueryIpRangeMsg` 加入 `AccountAPIs()` 返回的 `CatalogUse` 清单，独立核对绑定保护、镜像和实际可用规格。每次在 `WithSession` 回调中调用 `zsvirt.NewEndpoint`，不要缓存会话或沿用其他项目的能力证明。
2. 在首机创建前使用管理员登记的 `EndpointTarget` 调用 `Preflight`。管理员通过 `EndpointControls.Resolve` 返回带有效期的独占预留和成员授权。核对管理端和节点的往返路径、健康检查流量、IP SAN 和动态池排除范围。使用 `Render` 处理仓库的 [cluster-template.yaml](../../cluster-template.yaml)，将核准地址填入 `ZSTACK_ENDPOINT_HOST`。输出把 Cluster 入口与 API Server 证书绑定到同一地址，在 ZStackCluster 使用 external 策略，三个初始化或加入路径均生成 ZSvirt providerID。渲染函数只转换模板，调用方须先核实上述条件。
3. 管理端用不可变计划明确旧成员和新成员。每次 `Reconcile` 最多提交一次带版本的成员变更。成员必须与真实项目、Machine 和 VM 绑定、网卡及地址一致。接入 `HTTPSHealth`，使用原 CA 和客户端证书核验目标 API。添加后重读成员及健康状态，再移除旧成员。结果未知时按原计划重读。网络类型、权限、路由或归属发生变化时停止写入，保留外部前端。

## 验证范围

| 条件 | 已验证 | 仍需现场验证 |
| --- | --- | --- |
| AC1 网络能力 | ZSvirt 1.2.0.62 专用 Normal 账号经 TLS 只读实测，Private IPv4 Basic L3 已启用 IPAM、DHCP、Userdata。按 L3 查询的地址池与网络内嵌范围一致。测试拒绝 PortGroup、VPC 和不一致的地址池 | 实际预留、监听权限、路由及后端防火墙 |
| AC2 地址保留 | 测试替身按先加后删顺序替换成员。模板断言覆盖七个资源、原地址、证书 SAN 和 providerID | 使用原客户端跨真实后端切换并测量中断 |
| AC3 能力失效 | 测试模拟健康检查期间网络变更、角色撤销、路由缺失、成员地址复用和所有权冲突。未发生成员写入 | 在授权环境重测并复核外部资源归属 |

真实网络读取未创建监听器、修改云资源或验证高可用。上述结果不能单独用于放行该组合。

在仓库根目录执行以下检查。

```sh
go test -count=1 ./internal/cloud/zsvirt ./templates/endpoint/zsvirt
golangci-lint run --config config/golangci.yml ./internal/cloud/zsvirt ./templates/endpoint/zsvirt
```
