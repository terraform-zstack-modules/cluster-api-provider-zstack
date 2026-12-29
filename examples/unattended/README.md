# 无人值守申请示例

先由站点管理员完成[站点配置](../../docs/operations/unattended.md)。普通用户只绑定 [zstack-request-submitter](../../config/rbac/request_submitter_role.yaml)，仅使用已授权租户上下文。以下命令从仓库根目录执行。

1. 根据平台选 [Cloud](../../config/samples/request-cloud.yaml) 或 [ZSvirt](../../config/samples/request-zsvirt.yaml)，使用管理员发布的身份和策略名称。下例选择 Cloud。

```sh
kubectl auth whoami
kubectl create -f config/samples/request-cloud.yaml
kubectl -n team-a get zstackclusterrequest demo-cloud -o yaml
```

2. 等待原 UID 对应的状态进入 Ready，且 observedGeneration 与 generation 一致。逐次调整，每次等到该代次完成。单工作节点进入 Degraded 是预期行为。正常修改只提交工作节点数。

```sh
kubectl -n team-a patch zstackclusterrequest demo-cloud --type=merge -p '{"spec":{"workerReplicas":3}}'
kubectl -n team-a get zstackclusterrequest demo-cloud -o yaml
kubectl -n team-a patch zstackclusterrequest demo-cloud --type=merge -p '{"spec":{"workerReplicas":1}}'
kubectl -n team-a get zstackclusterrequest demo-cloud -o yaml
```

3. 核对申请 UID 后取消申请，观察删除。自动化客户端另加 UID 和 resourceVersion 前置条件，参见[管理 API 测试](../../test/release/v03/x509_test.go)。未确认的回收必须交给站点管理员按原 UID 对账，不可强删终结器。

```sh
kubectl -n team-a delete zstackclusterrequest demo-cloud --wait=false
kubectl -n team-a get zstackclusterrequest demo-cloud
```

用户不需要平台账户、节点 IP 或逐机操作授权。[独立核销角色](revoke-rbac.yaml)只供管理员部署，不能分给申请人。
