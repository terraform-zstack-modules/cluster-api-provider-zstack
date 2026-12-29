# 管理端站点身份与资源授权

管理员在管理集群登记一次连接，随后为每个命名空间、项目和版本组合单独创建策略。两个对象均为集群作用域，仅由站点管理员维护。原有[版本 2 文件登记](../../internal/registration/README.md)可继续独立读取。迁移时确保同一个工作池和入口只有一个写入者。

## 登记顺序

1. 在受保护的管理器命名空间创建凭据 Secret，使用 HTTPS 时另建 CA Secret。禁止向租户授予该命名空间的工作负载、服务账号或 Secret 权限，也不要向租户授予 Namespace 和站点对象的写权限。管理器的 ClusterRole 仅新增读取 Namespace、读取两个站点对象和修补其 status 的权限。平台 Secret 沿用单条 get。
2. 核验服务端版本及 HTTPS 源、证书链和主机名。仅支持 HTTP 的隔离管理网按[连接限制](connection.md)登记，在新身份的 `spec` 设置 `allowInsecureHTTP: true` 和 HTTP 源站，省略 `ca` 与 `caResourceVersion`。先更新 CRD、准入和管理器，再创建该身份。登记身份后读回它的 UID，作为目录、导入记录和会话的 `connectionID`。不得用 Secret 名称、用户填写的 ID 或地址替代。
3. 核验目标 Namespace 的 UID 和系统维护的 `kubernetes.io/metadata.name` 标签。使用下例中的字段创建策略。允许多个申请共享一条有效策略，节点额度合计控制面和工作节点。另一个命名空间需要另一条策略。

示例仅展示字段关系。所有 UID、资源版本、地址、版本和有效期均须使用实际核验值。示例不代表该组合已通过平台验收。

```yaml
apiVersion: infrastructure.cluster.x-k8s.io/v1alpha1
kind: ZStackClusterIdentity
metadata:
  name: site-cloud
spec:
  platform: cloud
  endpoint: https://cloud.example.invalid
  serverVersion: "5.5.31"
  credential: {name: platform-login, uid: login-secret-uid}
  ca: {name: platform-trust, uid: ca-secret-uid}
  caResourceVersion: "117"
---
apiVersion: infrastructure.cluster.x-k8s.io/v1alpha1
kind: ZStackResourcePolicy
metadata:
  name: project-a
spec:
  identityRef: {name: site-cloud, uid: site-cloud-uid}
  namespaceSelector: {name: team-a, uid: team-a-uid}
  project: demo
  accountUUID: "11111111111111111111111111111111"
  networkID: "22222222222222222222222222222222"
  imageID: "33333333333333333333333333333333"
  kubernetesVersion: v1.37.4
  nodeQuota: 6
  endpointMode: ExternalTCP
  addressPool: 192.0.2.16/28
  allowStopStart: true
  retirement: Delay
  enabled: true
  validUntil: "2030-01-01T00:00:00Z"
```

## 复核、轮转与撤销

使用 `SiteReader` 时注入管理器的非缓存 API Reader 和受保护命名空间。认证主体及申请归属核实后调用 `Resolve`，从 API 读取策略、命名空间和身份。仅接受活动命名空间、正确的名称与 UID 以及匹配的系统标签。业务自定义标签不参与授权。未授权请求在读取平台 Secret 元数据之前即被拒绝。拒绝仅返回统一原因。

将返回的 `SiteBinding` 保存在受保护的审批回执中。签发前另行在线验证账号、版本、项目、日志隔离、配额、镜像和地址可用性。每次写入前使用当前时间和旧回执调用 `Revalidate`。解析结束时再次核对策略，发现删除、禁用、过期、代次或 UID 不符时禁止继续。此检查不能替代平台侧的授权和并发控制。status 仅允许校验代次和固定原因，不能授予写权限。

| 事件 | 处置 |
|---|---|
| 同后端原地更新凭据 | 保持连接 UID，拒绝旧资源版本的回执。撤销旧会话，重验项目与账号，重新授权后再写入 |
| 同名重建凭据、CA 元数据版本变化或后端改址 | 暂停授权。创建新身份及独立的目录和策略，禁止继承旧映射 |
| 策略撤销或到期 | 停止新写入，保留原任务标识供独立授权的对账和清理使用。再次启用后仍须重新审批 |
| 命名空间同名重建 | 旧策略失效。核实新归属后重新登记 |

本层提供 CRD、RBAC 和授权检查函数。单声明控制器接线、在线审批和会话管理由后续模块承担。单独创建这两个对象不会发起云端操作。

## 复验

按[工具链](../development/toolchain.md)准备环境。运行 `make generate manifests` 并检查生成差异。设置 `KUBEBUILDER_ASSETS` 后运行 `go test -count=1 ./api/v1alpha1 ./internal/webhook ./internal/registration`。授权测试在隔离的 envtest API 中核验租户权限、命名空间隔离、不可变字段、轮转、撤销期间的并发读取及同名重建。未使用真实平台凭据。
