# 管理员提交与重放

工具在管理集群创建一个 Cluster、一个 ZStackCluster、两个 ZStackMachineTemplate、一个 KubeadmControlPlane、一个 KubeadmConfigTemplate 和一个 MachineDeployment。提交只读写管理 API。控制器在[独立登记](../../../docs/design/registration.md)和后续在线核验通过后才会供应虚机。重放不会执行扩缩、补丁、删除或回滚。

## 前提

- 平台已安装对应版本的 CAPI、KCP、CABPK 和基础设施 Provider。为每个受信管理员分配独立的短期主体。管理命名空间由平台控制，禁止非受信主体直接创建、修改或复制对象与归属注解。注解可被直接写入者伪造，不能替代权限隔离。
- 确保主体能查询 API discovery、读取 kube-system 命名空间、创建 authentication.k8s.io 的 SelfSubjectReview 和 authorization.k8s.io 的 SelfSubjectAccessReview。目标命名空间内仅需上述六类资源的 get 和 create。无需读取 Secret、修改状态或删除对象。管理员负责从受保护来源取得令牌和审批材料，普通提交方只提供规格。
- 在可信构建环境运行 `go build -o capz-submit ./test/delivery/admission/cmd`，将适合管理机架构的可执行文件及已核实摘要的 [cluster-template.yaml](../../../templates/cluster-template.yaml) 随本轮物料送往隔离环境。工具运行时不调用 go、kubectl 或外部认证插件。

## 操作

1. 在仓库外的受保护目录准备下列路径。变量只指向文件，不在命令行传递令牌。管理集群目标文件示例为 `{"server":"https://127.0.0.1:6443","caSHA256":"sha256:<CA 文件字节的 64 位小写十六进制摘要>","systemUID":"<管理集群 kube-system UID>"}`。也允许证书 SAN 覆盖的已批准管理网 IPv4。核对管理集群身份，不能传业务集群端点。按[预检材料说明](../../../docs/design/delivery-preflight.md)准备独立的审批 JSON 与请求 JSON。为每个声明预留唯一且稳定的回执路径，父目录需支持同目录硬链接。首次运行前不要创建空回执。
2. 使用受限主体执行提交。启用严格服务端试提交，检查所有缺件后才写入。命令首次获得 Cluster UID 后立即以 0600 临时文件和不可覆盖的硬链接保存回执。标准输出保存到受保护的本轮记录，不要重定向到回执路径。

```sh
umask 077
./capz-submit -apply -target "$MANAGEMENT_TARGET" -ca "$MANAGEMENT_CA" \
  -token-file "$MANAGEMENT_TOKEN_FILE" -request "$REQUEST" -approvals "$APPROVALS" \
  -template "$RELEASED_TEMPLATE" -receipt "$RECEIPT"
```

3. 对照输出 ClusterUID 和 InfrastructureUID 确认两个管理对象。Created 仅统计本轮收到成功响应的创建。ControlPlane 和 Workers 的 Desired 取自当前规格，Actual 来自 status.replicas，未观测时保留 null，另列 Generation 和 ObservedGeneration 判断滞后。中断后刷新审批，保留同一主体、声明、预留、模板和回执路径重新执行，复核原 UID。即使池已扩缩，也保持现有规模。提交成功不能证明节点或业务网络已就绪。

## 失败边界

| 现象 | 处理 |
| --- | --- |
| AccessDenied 或 ManagementIdentityRejected | 复核目标 CA、端点、系统 UID、短期主体和命名空间权限。禁止改用全局管理员绕过检查 |
| 字段校验错误或 AdmissionFailed | 核对请求、当前审批、CRD 和 webhook。不得使用过期或模拟审批 |
| ObservationUnavailable | 根据审计复核未确认的 POST，再按原声明读取回补。禁止直接删除已受理对象 |
| NameConflict、DeclarationChanged 或 ReceiptConflict | 停止。核对原主、受信回执和 API 对象。切勿删除回执、伪造注解或接管同名资源 |
| BindingRequired | 从受保护登记确认当前绑定和原 Cluster UID，刷新预留证据。地址占用必须能归属到原集群的首机 |

API 资源没有跨对象事务。丢失全部本地记录且原 Cluster 已删除时，单靠名称无法区分同名新请求。由受信系统持久保管回执和审计记录，原件丢失须先核实归属。新建同名集群应重新审批并使用新的声明记录。

## 验证

按[工具链说明](../../../docs/development/toolchain.md)设置 KUBEBUILDER_ASSETS，在仓库根目录运行 `go test -count=1 ./internal/delivery ./test/delivery/admission/...`。预检夹具验证字段定位。TestCommandStrict 覆盖非整数、重复字段和多余输入。TestSubmitReplay 使用 envtest 管理 API、真实 CRD、身份及权限检查，覆盖创建成功但返回丢失、第四个对象前中断、补齐缺件、读取实际副本、保留已调整规模、异主同名、绑定冲突和删除后禁止复用回执。测试没有运行真实供应控制器、云 API 或跨节点验收。
