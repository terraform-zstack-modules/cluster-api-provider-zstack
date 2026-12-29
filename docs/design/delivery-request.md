# 用一份声明申请业务集群

`ZStackClusterRequest` 是租户命名空间内的交付意图。实际业务集群仍由 CAPI 的 Cluster 和 Machine 管理。本阶段提供申请、查询、受控扩缩容与删除的管理 API，控制器接线前不会创建云主机。

## 站点准备

管理员先按[身份与资源策略](identity-policy.md)注册站点，核验指定租户命名空间的名称和 UID，批准一个版本并留足控制面与工作节点的配额。确保两类准入 webhook 已就绪，失败时拒绝写入。给每个租户分配独立命名空间。具有该命名空间 get 权限的主体可以按名称读取同域申请及状态，不能将互不信任的租户放在同一个命名空间。

管理员将[申请角色](../../config/rbac/request_submitter_role.yaml)装入目标命名空间，使用 RoleBinding 绑定稳定、不可复用的认证用户。此角色没有读取 Secret、管理策略、写 status、列出或批量删除申请的权限。不要在共享管理命名空间授予该角色。

```sh
kubectl -n team-a create -f config/rbac/request_submitter_role.yaml
kubectl -n team-a create rolebinding request-alice --role=zstack-request-submitter --user=alice
```

## 使用与预期结果

1. 申请人选择 [Cloud](../../config/samples/request-cloud.yaml) 或 [ZSvirt](../../config/samples/request-zsvirt.yaml) 示例，填入管理员公布的身份与策略名称、命名空间和版本，使用 `kubectl create -f config/samples/request-cloud.yaml`。示例申请一个控制面和两个工作节点。使用 `kubectl -n team-a get zstackclusterrequest demo-cloud -o yaml` 查看 UID、代次和状态。首次创建时状态可以为空。
2. 执行 `kubectl -n team-a patch zstackclusterrequest demo-cloud --type=merge -p '{"spec":{"workerReplicas":3}}'`。在当前策略允许时，工作节点期望数变为 3，代次增加。至少保留一个工作节点，申请的总节点数不得超过策略上限。并发占额和可用容量仍由在线审批核实。
3. 确认申请身份后执行 `kubectl -n team-a delete zstackclusterrequest demo-cloud --wait=false`。撤销站点授权后原申请人仍可取消。已取得保护的对象进入删除中，等待管理器完成对账后移除保护。自动化客户端删除应带原 UID 的 precondition，避免迟到操作误删同名新申请。

## 准入边界

- CREATE 从 Kubernetes 认证信息取用户名及可用的用户 UID，同时记录连接 UID、策略 UID。用户无法指定或替换该注解。用户名以 `system:` 开头的主体不能提交申请。认证系统不提供 UID 时，必须确保用户名永久唯一。
- 只接受示例的五个 spec 字段。CRD 在 spec 中保留未知键供 webhook 严格解码，即使客户端忽略字段校验，未知凭据、脚本、端点、批准标记也会被拒绝。请用 create 和受限 patch，客户端 apply 留下的原始声明注解也会被拒绝。
- 每次创建及扩缩容都核验当前站点范围、有效期和版本。申请人仅能变更自己的工作节点数。控制器在首次取得资源前增加删除保护，只有受信管理器可更新状态或在删除时解除保护。管理器也不能改写申请的节点数量。就绪状态需要当前代次和两个关联 UID，已记录的 UID 不允许替换。状态代次滞后时，不能把先前结果用于新规格。
- 同名重建会取得独立 UID。回执、额度和资源绑定应按申请 UID 隔离。恢复操作需重新读取申请与站点授权，不能凭名称复用旧回执。

按[工具链说明](../development/toolchain.md)设置 envtest 后执行 `go test -count=1 ./api/v1alpha1 ./internal/webhook ./test/security/tenant`。准入测试使用真实的隔离管理 API、RBAC 和 webhook，两个平台注册值均为合成样例。
