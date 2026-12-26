# Cloud 引导投递与身份核验

这里仅使用合成样本。发布证据按连接、命名空间、项目、网络、镜像和版本单独留存在受控环境。不得提交现场响应、实例标识、凭据、原始引导、令牌、控制台输出或可逆的系统标签。

## 离线回归

在 Provider 仓库根目录执行以下检查，无需 Cloud 凭据。

```sh
go test -count=1 ./test/images/node-catalog
go test -count=1 ./internal/services/vm
go test -count=1 -run 'Test(CloudBootstrapDelivery|DeliveryEvidence|CreateWire|ReservedAddressCreate)$' ./internal/cloud/zstack
```

- [目录验收](../../../docs/images/node-catalog.md)核对源摘要、双角色报告、平台导入和目标范围。合成目录只用于测试。实际登记缺失、冲突或不可用时停止创建。
- [引导读取](../../../internal/services/vm/bootstrap.go)按 Machine、KubeadmConfig 和 Secret 的 UID 链核对。仅信任签发方绑定到该 Secret 版本的到期证据。
- [投递测试](../../../internal/cloud/zstack/userdata_test.go)通过上述读取器和 TLS 替身验证。合法样本仅提交一次，按标准 base64 解码一次后原始字节摘要一致。跨机引用与已知过期均为零次创建。另用合成报告验证截断、二次编码、缺失或冲突的身份、跨范围复用和输出脱敏。

## 隔离单机复核

1. 在授权项目核实[连接与权限](../../../docs/design/connection.md)、导入及地址。使用独占来宾和无敏感内容的 Jinja 标记，预分配 UUID。记录原始字节长度和 SHA-256，再以同一创建请求中的一个 `userdata::` 系统标签投递。仅对原始字节做一次标准 base64 编码。保留原始换行，禁止转发 Kubernetes Secret 的 JSON 编码。
2. 等待 cloud-init 完成。经独立可信的采集通道核对 `cloud-id` 为 `zstack`，对来宾的 `/var/lib/cloud/instance/user-data.txt` 原始文件计算长度及摘要。将 `v1.instance_id`、Jinja 渲染结果分别与受保护的唯一云端 VM UUID 逐字比较，要求 32 个小写十六进制字符。DMI UUID 去连字符转小写只能辅助核对。另行检查跨机读取隔离，禁止以 VM 运行、地址相同或来宾自报代替归属与隔离证据。
3. 在受保护的登记流程中将原始标记请求、精确查询结果和独立证据交给 [VerifyUserData](../../../internal/cloud/zstack/userdata.go)。失败时撤回该组合的投递资格，禁止沿用先前成功记录。仅在 `DeliveryProof.Covers` 覆盖当前范围和原始字节数、导入和反例均通过后登记。扩大上限需重新使用相应长度的标记。单机检查不证明 kubeadm 入群、NodeRef、完整载荷上限或敏感副本清理。回收时核对原绑定，区分回收站、不可见与确认清除。

## 来宾拒绝与恢复

使用同一交付盘，对照 Packer 仓库 `1282c9c` 的 `examples/kubernetes-node/tests/bootstrap/README.md`。在隔离 KVM 上运行其 `tests/bootstrap/verify.sh`，核对制品摘要与双角色报告。要求初始化与加入使用同一 CA，重启保留各自身份，空输入、截断、过期加入与断网中断各使用新来宾，均无额外 Node、独立控制平面或已加入身份。报告必须包含所有反例并满足 `passed`、`unchanged` 和 `clean`。该检查使用 NoCloud，不能替代 Cloud 通道核验。

受控记录用原 Machine 及操作关联失败阶段，只公开固定原因和恢复动作。时效未知时必须由来宾实际校验，不得推定成功。

| 阶段 | 拒绝原因或观察 | 恢复动作 |
| --- | --- | --- |
| 提交前 | BootstrapOwnerMismatch、BootstrapExpired | 核对原 Machine 的引用和签发版本，由上游重新签发，拒绝重放 |
| 归属 | DeliveryEvidenceMissing、InstanceIdentityUntrusted | 停用组合，复核原绑定、唯一 VM、数据源与隔离策略 |
| 传输 | UserDataTruncated、UserDataMismatch | 核实原机、编码和容量，用新标记重新验证 |
| 加入 | 过期、缺失、截断、中断或结果未知 | 先核对原 VM 和 API 注册，按上游流程替换，禁止自动重投旧材料或回退为初始化 |
